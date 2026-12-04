package scanners

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	"governedcode/internal/platform/logging"
)

// Finding is a normalized finding produced from one tool's output.
type Finding struct {
	ScannerKey     string
	Category       string
	RuleID         string
	Title          string
	Description    string
	Severity       string // critical | high | medium | low | info
	CWE            []string
	CVE            string
	CVSS           *float64
	PackageName    string
	PackageVersion string
	FixedVersion   string
	FilePath       string
	// Snippet is code context captured by the worker (redacted).
	Snippet      string
	SnippetStart *int
	StartLine    *int
	EndLine      *int
	Fingerprint  string
	// LegacyFingerprint is the finding's fingerprint under the previous
	// fingerprint version, when it differs (dependency findings whose
	// package identity is now normalized). Stored findings with it are
	// re-keyed instead of being replaced (scans.upsertFindings), and
	// evidence is located by either.
	LegacyFingerprint string
	// Confidence is high | medium | low | unknown (see confidenceOf).
	Confidence string
	// CVSSVector and CVSSVersion when the tool reports a vector.
	CVSSVector  string
	CVSSVersion string
}

// confidenceOf estimates how likely a result is a true positive. Tools'
// default "precision: very-high" is not a signal (it is set for every
// rule), so only explicit lower precisions or confidence metadata count;
// otherwise the category decides: version matches of known vulnerable
// packages and policy checks are high, pattern-based secrets and code
// findings medium.
func confidenceOf(category string, props map[string]any) string {
	for _, k := range []string{"confidence", "precision"} {
		if v, ok := props[k].(string); ok {
			switch strings.ToLower(v) {
			case "high":
				if k == "confidence" {
					return "high"
				}
			case "medium":
				return "medium"
			case "low":
				return "low"
			}
		}
	}
	switch category {
	case "sca", "container", "iac", "license", "misconfiguration", "binary":
		return "high"
	case "secrets", "sast":
		return "medium"
	}
	return "unknown"
}

var cvssPrefix = regexp.MustCompile(`^CVSS:(3\.0|3\.1|4\.0)/`)

// vectorVersion returns the CVSS version of a vector ("" if unknown).
func vectorVersion(v string) string {
	if m := cvssPrefix.FindStringSubmatch(v); m != nil {
		return m[1]
	}
	if strings.HasPrefix(v, "AV:") {
		return "2.0"
	}
	return ""
}

// Severities in descending order.
var Severities = []string{"critical", "high", "medium", "low", "info"}

// SeverityRank returns 4 for critical down to 0 for info.
func SeverityRank(s string) int {
	for i, v := range Severities {
		if v == s {
			return len(Severities) - 1 - i
		}
	}
	return 0
}

// FromScore maps a CVSS-style score to a severity.
func FromScore(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0:
		return "low"
	}
	return "info"
}

// NormalizePath makes repository-relative, slash-separated paths and strips
// worker workspace prefixes so fingerprints are stable across runs.
func NormalizePath(p string) string {
	p = strings.TrimPrefix(p, "file://")
	p = strings.ReplaceAll(p, `\`, "/")
	// Workers scan /work/<job>/src; tools report that prefix with or without
	// the leading slash.
	p = workspacePrefix.ReplaceAllString(p, "")
	p = path.Clean("/" + p)
	// Tools that print paths relative to their working directory report
	// ../../work/<job>/src/...; cleaned, that is the workspace prefix too.
	p = workspacePrefix.ReplaceAllString(p, "/")
	return strings.TrimPrefix(p, "/")
}

var (
	workspacePrefix = regexp.MustCompile(`^/?work/[^/]+/src/`)
	cweRe           = regexp.MustCompile(`(?i)CWE-(\d{1,5})`)
	cveRe           = regexp.MustCompile(`(?i)\b(CVE-\d{4}-\d{4,})\b`)
)

// Fingerprint computes the stable identity of a finding. Line numbers are
// deliberately excluded so findings survive code moving around.
//
// Fingerprint version 2 (Governed Code 2.1) normalizes the package identity of
// dependency findings so that tools naming the same package or version
// differently merge into one finding: names are lower-cased with runs of
// "-", "_" and "." folded to "-" (PEP 503 for PyPI, and npm scopes'
// case), and a leading "v" of a version is dropped (Go modules). Maven
// names must be group:artifact (the Grype parser adds the group from the
// package URL). LegacyFingerprint is version 1.
func Fingerprint(f Finding, snippetKey string) string { return fingerprint(f, snippetKey, true) }

// LegacyFingerprint is the version 1 fingerprint (package identity as the
// tool reported it).
func LegacyFingerprint(f Finding, snippetKey string) string { return fingerprint(f, snippetKey, false) }

// Matches reports whether fp is the finding's fingerprint, current or
// legacy (stored findings from before a fingerprint version change).
func (f Finding) Matches(fp string) bool {
	return fp != "" && (f.Fingerprint == fp || f.LegacyFingerprint == fp)
}

// setFingerprint sets Fingerprint and, when it differs, LegacyFingerprint.
func setFingerprint(f *Finding, snippetKey string) {
	f.Fingerprint = Fingerprint(*f, snippetKey)
	f.LegacyFingerprint = ""
	if l := LegacyFingerprint(*f, snippetKey); l != f.Fingerprint {
		f.LegacyFingerprint = l
	}
}

var pkgSepRe = regexp.MustCompile(`[-_.]+`)

// NormalizePackageName is the package identity used in fingerprints.
func NormalizePackageName(name string) string {
	return pkgSepRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-")
}

// NormalizePackageVersion is the version used in fingerprints.
func NormalizePackageVersion(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if len(v) > 1 && v[0] == 'v' && v[1] >= '0' && v[1] <= '9' {
		v = v[1:]
	}
	return v
}

func fingerprint(f Finding, snippetKey string, normalized bool) string {
	family := f.Category
	if family != "sca" {
		family = f.ScannerKey // non-SCA findings are tool-specific
	}
	secondary := ""
	if f.Category == "sca" {
		vuln := f.CVE
		if vuln == "" {
			vuln = f.RuleID
		}
		name, version := f.PackageName, f.PackageVersion
		if normalized {
			name, version = NormalizePackageName(name), NormalizePackageVersion(version)
		}
		secondary = strings.ToLower(name + "@" + version + "|" + vuln)
	}
	h := sha256.New()
	for _, part := range []string{legacyBrand(family), legacyBrand(ruleForFingerprint(f)), NormalizePath(f.FilePath), snippetKey, secondary} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// legacyBrand maps the Governed Code spelling in a rule ID or scanner key
// back to the PATHOS 3.x spelling before hashing, so findings of the
// built-in rules (governedcode.crypto.*, GOVERNEDCODE-K8S-001, rule paths
// under /opt/governedcode/rules) keep the fingerprints they had in 3.x and
// an upgraded installation keeps their triage state and history.
func legacyBrand(s string) string {
	if !strings.Contains(strings.ToLower(s), "governedcode") {
		return s
	}
	return strings.NewReplacer("governedcode", "pathos", "GOVERNEDCODE", "PATHOS", "GovernedCode", "Pathos").Replace(s)
}

func ruleForFingerprint(f Finding) string {
	if f.Category == "sca" {
		// Different SCA tools name the same advisory differently; the
		// secondary key carries the vulnerability identity.
		return "sca"
	}
	return f.RuleID
}

// --- SARIF -----------------------------------------------------------------

type sarifLog struct {
	Runs []struct {
		Tool struct {
			Driver struct {
				Name  string      `json:"name"`
				Rules []sarifRule `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []sarifResult `json:"results"`
	} `json:"runs"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription *sarifMsg      `json:"shortDescription"`
	FullDescription  *sarifMsg      `json:"fullDescription"`
	Help             *sarifMsg      `json:"help"`
	Properties       map[string]any `json:"properties"`
	DefaultConfig    *struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
}

type sarifMsg struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string   `json:"ruleId"`
	RuleIndex *int     `json:"ruleIndex"`
	Level     string   `json:"level"`
	Message   sarifMsg `json:"message"`
	Locations []struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine int       `json:"startLine"`
				EndLine   int       `json:"endLine"`
				Snippet   *sarifMsg `json:"snippet"`
			} `json:"region"`
		} `json:"physicalLocation"`
	} `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
}

// MaxFindingsPerReport bounds work per scanner run.
const MaxFindingsPerReport = 20000

// ParseSARIF parses a SARIF 2.1 log produced by scanner key.
func ParseSARIF(key string, raw []byte) ([]Finding, error) {
	sc, ok := Resolve(key)
	if !ok {
		return nil, fmt.Errorf("unknown scanner %q", key)
	}
	var log sarifLog
	if err := json.Unmarshal(raw, &log); err != nil {
		return nil, fmt.Errorf("%s: invalid SARIF: %w", key, err)
	}
	var out []Finding
	for _, run := range log.Runs {
		rules := map[string]sarifRule{}
		for _, r := range run.Tool.Driver.Rules {
			rules[r.ID] = r
		}
		for _, res := range run.Results {
			if len(out) >= MaxFindingsPerReport {
				return out, errors.New("report truncated: too many findings")
			}
			rule := rules[res.RuleID]
			if res.RuleID == "" && res.RuleIndex != nil && *res.RuleIndex < len(run.Tool.Driver.Rules) {
				rule = run.Tool.Driver.Rules[*res.RuleIndex]
				res.RuleID = rule.ID
			}
			f := Finding{ScannerKey: key, Category: sc.FindingCategory(), RuleID: res.RuleID}
			f.Title = firstNonEmpty(textOf(rule.ShortDescription), rule.Name, res.RuleID)
			f.Description = logging.RedactString(truncate(firstNonEmpty(res.Message.Text, textOf(rule.FullDescription), textOf(rule.Help)), 4000))
			snippet := ""
			if len(res.Locations) > 0 {
				loc := res.Locations[0].PhysicalLocation
				f.FilePath = NormalizePath(loc.ArtifactLocation.URI)
				if loc.Region.StartLine > 0 {
					sl := loc.Region.StartLine
					f.StartLine = &sl
					el := max(loc.Region.EndLine, sl)
					f.EndLine = &el
				}
				if loc.Region.Snippet != nil {
					snippet = strings.Join(strings.Fields(loc.Region.Snippet.Text), " ")
				}
			}
			if ctx, ok := res.Properties["governedcode_context"].(string); ok && f.Category != "secrets" {
				f.Snippet = truncate(logging.RedactString(ctx), 16000)
				if st, ok := res.Properties["governedcode_context_start"].(float64); ok && st > 0 {
					n := int(st)
					f.SnippetStart = &n
				}
			}
			if c := ruleCategory(res.RuleID, rule.Properties); c != "" && (key == Opengrep || key == SemgrepCE) {
				f.Category = c
				if secretRuleRe.MatchString(res.RuleID) {
					// Rules about hard-coded keys match the key itself: keep
					// it out of the stored code context.
					f.Snippet, f.SnippetStart = "", nil
				}
			}
			f.Severity = severityOf(sc, rule, res)
			f.Confidence = confidenceOf(f.Category, rule.Properties)
			for _, k := range []string{"cvssv3_vector", "cvssv40_vector", "cvss_vector"} {
				if v, ok := rule.Properties[k].(string); ok && vectorVersion(v) != "" && len(v) <= 300 {
					f.CVSSVector, f.CVSSVersion = v, vectorVersion(v)
					break
				}
			}
			f.CWE = cwesOf(rule, res)
			f.CVE = firstMatch(cveRe, res.RuleID, f.Title, res.Message.Text)
			if score, ok := scoreOf(rule.Properties, res.Properties); ok {
				f.CVSS = &score
			}
			if f.Category == "sca" || key == TrivyImage {
				f.PackageName, f.PackageVersion, f.FixedVersion = packageOf(key, res)
			}
			applyToolRules(&f, res)
			snippetKey := ""
			switch {
			case f.Category == "sca":
				// Identity is package@version|vulnerability (+ manifest path).
			case key == TrivyImage && f.PackageName != "":
				snippetKey = hashOf(strings.ToLower(f.PackageName + "@" + f.PackageVersion))
			case f.Category == "secrets":
				// Secrets are redacted; distinguish by the (redacted) message
				// and gitleaks' fingerprint-relevant fields.
				snippetKey = hashOf(res.Message.Text + "|" + res.PartialFingerprints["commitSha"] + res.PartialFingerprints["primaryLocationLineHash"])
			case snippet != "":
				snippetKey = hashOf(snippet)
			default:
				snippetKey = hashOf(res.Message.Text)
			}
			setFingerprint(&f, snippetKey)
			out = append(out, f)
		}
	}
	return out, nil
}

func severityOf(sc Scanner, rule sarifRule, res sarifResult) string {
	if sc.Category == "secrets" {
		return "high"
	}
	// Tool-provided severity labels (Trivy, Checkov, Opengrep).
	for _, props := range []map[string]any{res.Properties, rule.Properties} {
		for _, k := range []string{"severity", "Severity"} {
			if v, ok := props[k].(string); ok {
				switch strings.ToLower(v) {
				case "critical":
					return "critical"
				case "high", "error":
					return "high"
				case "medium", "moderate", "warning":
					return "medium"
				case "low":
					return "low"
				case "info", "informational", "negligible", "unknown":
					return "info"
				}
			}
		}
	}
	if score, ok := scoreOf(rule.Properties, res.Properties); ok {
		return FromScore(score)
	}
	if sc.Category == "iac" {
		// Checkov marks every failed policy as "error"; without a real
		// severity, medium is the honest default.
		return "medium"
	}
	level := res.Level
	if level == "" && rule.DefaultConfig != nil {
		level = rule.DefaultConfig.Level
	}
	switch level {
	case "error":
		return "high"
	case "warning":
		return "medium"
	case "note":
		return "low"
	}
	return "info"
}

func scoreOf(props ...map[string]any) (float64, bool) {
	for _, p := range props {
		switch v := p["security-severity"].(type) {
		case string:
			if f, err := strconv.ParseFloat(v, 64); err == nil && f >= 0 && f <= 10 {
				return f, true
			}
		case float64:
			if v >= 0 && v <= 10 {
				return v, true
			}
		}
	}
	return 0, false
}

func cwesOf(rule sarifRule, res sarifResult) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		for _, m := range cweRe.FindAllStringSubmatch(s, -1) {
			id := "CWE-" + m[1]
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	for _, props := range []map[string]any{rule.Properties, res.Properties} {
		if tags, ok := props["tags"].([]any); ok {
			for _, t := range tags {
				if s, ok := t.(string); ok {
					add(s)
				}
			}
		}
		if s, ok := props["cwe"].(string); ok {
			add(s)
		}
		if l, ok := props["cwe"].([]any); ok {
			for _, t := range l {
				if s, ok := t.(string); ok {
					add(s)
				}
			}
		}
	}
	if len(out) > 10 {
		out = out[:10]
	}
	return out
}

var (
	trivyPkgRe = regexp.MustCompile(`Package: (\S+)\s*\nInstalled Version: (\S+)(?:\s*\nVulnerability [^\n]*)?(?:[\s\S]*?Fixed Version: (\S+))?`)
	grypePkgRe = regexp.MustCompile(`(?i)package:?\s+([^\s,]+),?\s+version\s+([^\s,]+)`)
	osvPkgRe   = regexp.MustCompile(`Package '([^']+)@([^']+)'`)
)

// packageOf extracts package identity for SCA results.
func packageOf(key string, res sarifResult) (name, version, fixed string) {
	msg := res.Message.Text
	// Imported SARIF of these tools (import-<category>-<tool>) has the
	// same messages as their native runs.
	if m := importKeyRe.FindStringSubmatch(key); m != nil {
		switch m[2] {
		case "trivy":
			key = TrivyFS
		case Grype, OSVScanner:
			key = m[2]
		}
	}
	switch key {
	case TrivyFS, TrivyImage:
		if m := trivyPkgRe.FindStringSubmatch(msg); m != nil {
			return m[1], m[2], m[3]
		}
	case Grype:
		if m := grypePkgRe.FindStringSubmatch(msg); m != nil {
			return m[1], strings.TrimSuffix(m[2], "."), ""
		}
	case OSVScanner:
		if m := osvPkgRe.FindStringSubmatch(msg); m != nil {
			return m[1], m[2], ""
		}
	}
	for _, k := range []string{"packageName", "package"} {
		if v, ok := res.Properties[k].(string); ok {
			name = v
		}
	}
	if v, ok := res.Properties["packageVersion"].(string); ok {
		version = v
	}
	return name, version, fixed
}

// misconfigurationRule reports whether an Opengrep rule is a framework
// configuration check: the Governed Code rules "governedcode.misconfig.*" and any rule
// whose metadata category (a SARIF tag) is "misconfiguration".
func misconfigurationRule(ruleID string, props map[string]any) bool {
	return ruleCategory(ruleID, props) == "misconfiguration"
}

// rulePackCategories maps the Governed Code rule packs (rule ids governedcode.<pack>.*)
// to their finding categories; a rule whose metadata category (a SARIF
// tag) is one of these categories is recorded under it as well.
var rulePackCategories = map[string]string{"misconfig": "misconfiguration", "crypto": "crypto", "database": "database",
	"ai": "ai", "cicd": "cicd"}

// ruleCategory returns the finding category of an Opengrep or Semgrep rule
// that belongs to a Governed Code rule pack or declares such a category, else "".
func ruleCategory(ruleID string, props map[string]any) string {
	id := opengrepPrefix.ReplaceAllString(ruleID, "")
	rest, ok := strings.CutPrefix(id, "governedcode.")
	if !ok {
		// Findings reported by PATHOS 3.x rule packs (pathos.<pack>.*).
		rest, ok = strings.CutPrefix(id, "pathos.")
	}
	if ok {
		if pack, _, ok := strings.Cut(rest, "."); ok && rulePackCategories[pack] != "" {
			return rulePackCategories[pack]
		}
	}
	if tags, ok := props["tags"].([]any); ok {
		for _, t := range tags {
			if s, ok := t.(string); ok {
				for _, c := range rulePackCategories {
					if strings.EqualFold(s, c) {
						return c
					}
				}
			}
		}
	}
	return ""
}

// secretRuleRe matches rule ids about hard-coded secrets and keys: their
// match is the secret itself.
var secretRuleRe = regexp.MustCompile(`(?i)hardcoded|password|api-key|credential|secret-key|session-secret|jwt-secret`)

// opengrepPrefix matches the path-derived prefix Opengrep adds to rule IDs.
var opengrepPrefix = regexp.MustCompile(`^(?:[a-z0-9_-]+\.)*?(?:rules\.)`)

// applyToolRules adjusts per-tool quirks.
func applyToolRules(f *Finding, res sarifResult) {
	if f.ScannerKey == Opengrep || f.ScannerKey == SemgrepCE {
		f.RuleID = opengrepPrefix.ReplaceAllString(f.RuleID, "")
		// The rule message is the useful title; the SARIF short description
		// is a generic "Opengrep Finding: <id>".
		if msg := strings.TrimSpace(res.Message.Text); msg != "" {
			if i := strings.Index(msg, ". "); i > 0 {
				msg = msg[:i+1]
			}
			f.Title = msg
		}
	}
	if f.ScannerKey == Zizmor {
		// zizmor reports its own severity and confidence per result.
		switch strings.ToLower(fmt.Sprint(res.Properties["zizmor/severity"])) {
		case "high":
			f.Severity = "high"
		case "medium":
			f.Severity = "medium"
		case "low":
			f.Severity = "low"
		case "informational", "unknown":
			f.Severity = "info"
		}
		switch c := strings.ToLower(fmt.Sprint(res.Properties["zizmor/confidence"])); c {
		case "high", "medium", "low":
			f.Confidence = c
		}
		// "<audit summary>: <detail>" makes a better title than the audit name.
		if msg, _, ok := strings.Cut(res.Message.Text, ": "); ok && msg != "" {
			f.Title = msg
		}
	}
	pkgFinding := f.Category == "sca" || f.ScannerKey == TrivyImage
	if pkgFinding && f.CVE == "" {
		f.CVE = firstMatch(cveRe, f.Description)
	}
	if pkgFinding && f.Title == f.RuleID && f.PackageName != "" {
		f.Title = fmt.Sprintf("%s in %s %s", f.RuleID, f.PackageName, f.PackageVersion)
	}
	f.Title = truncate(logging.RedactString(f.Title), 300)
}

func textOf(m *sarifMsg) string {
	if m == nil {
		return ""
	}
	return m.Text
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}

func firstMatch(re *regexp.Regexp, v ...string) string {
	for _, s := range v {
		if m := re.FindStringSubmatch(s); m != nil {
			return strings.ToUpper(m[1])
		}
	}
	return ""
}

func hashOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:8])
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// Excluded reports whether a repository-relative path matches any of the
// profile's exclusion globs ("vendor/**", "**/*_test.go", "docs/").
func Excluded(p string, globs []string) bool {
	for _, g := range globs {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		if strings.HasSuffix(g, "/") && strings.HasPrefix(p, g) {
			return true
		}
		if matchGlob(g, p) {
			return true
		}
	}
	return false
}

// matchGlob supports '*' (within a segment) and '**' (any number of segments).
func matchGlob(pattern, name string) bool {
	ps, ns := strings.Split(pattern, "/"), strings.Split(name, "/")
	var match func(i, j int) bool
	match = func(i, j int) bool {
		if i == len(ps) {
			return j == len(ns)
		}
		if ps[i] == "**" {
			for k := j; k <= len(ns); k++ {
				if match(i+1, k) {
					return true
				}
			}
			return false
		}
		if j == len(ns) {
			return false
		}
		ok, err := path.Match(ps[i], ns[j])
		return err == nil && ok && match(i+1, j+1)
	}
	return match(0, 0)
}

// Parse dispatches to the parser for a scanner's output format.
func Parse(key string, raw []byte) ([]Finding, error) {
	if key == Grype {
		return ParseGrypeJSON(raw)
	}
	if IsImportKey(key) {
		return parseImported(key, raw)
	}
	if key == Nuclei {
		return ParseNucleiJSONL(raw)
	}
	if key == Actionlint {
		return ParseActionlint(raw)
	}
	if IsNative(key) {
		return ParseNative(key, raw)
	}
	switch key {
	case EndpointCheck:
		return parseEndpoints(raw)
	case Cosign:
		return parseSignature(raw)
	case EndOfLife:
		return nil, errors.New("end-of-life findings come from the intelligence feed, not from scanner output")
	case AIBOM:
		return nil, nil // an inventory (SBOM), not findings
	}
	return ParseSARIF(key, raw)
}

type grypeDoc struct {
	Matches []struct {
		Vulnerability struct {
			ID          string `json:"id"`
			Severity    string `json:"severity"`
			Description string `json:"description"`
			Fix         struct {
				Versions []string `json:"versions"`
			} `json:"fix"`
			CVSS []struct {
				Type    string `json:"type"`
				Version string `json:"version"`
				Vector  string `json:"vector"`
				Metrics struct {
					BaseScore float64 `json:"baseScore"`
				} `json:"metrics"`
			} `json:"cvss"`
		} `json:"vulnerability"`
		RelatedVulnerabilities []struct {
			ID   string `json:"id"`
			CVSS []struct {
				Metrics struct {
					BaseScore float64 `json:"baseScore"`
				} `json:"metrics"`
			} `json:"cvss"`
		} `json:"relatedVulnerabilities"`
		Artifact struct {
			Name      string `json:"name"`
			Version   string `json:"version"`
			Type      string `json:"type"`
			Locations []struct {
				Path string `json:"path"`
			} `json:"locations"`
			PURL string `json:"purl"`
		} `json:"artifact"`
	} `json:"matches"`
}

// ParseGrypeJSON parses `grype -o json`, which (unlike its SARIF) carries
// CVE aliases, fix versions and CVSS scores.
func ParseGrypeJSON(raw []byte) ([]Finding, error) {
	var doc grypeDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("grype: invalid JSON: %w", err)
	}
	var out []Finding
	for _, m := range doc.Matches {
		if len(out) >= MaxFindingsPerReport {
			return out, errors.New("report truncated: too many findings")
		}
		v := m.Vulnerability
		f := Finding{ScannerKey: Grype, Category: "sca", RuleID: v.ID, PackageName: m.Artifact.Name, PackageVersion: m.Artifact.Version}
		f.CVE = firstMatch(cveRe, v.ID)
		var score float64
		for _, c := range v.CVSS {
			score = max(score, c.Metrics.BaseScore)
			// Prefer the primary source's vector, then the newest version.
			if ver := vectorVersion(c.Vector); ver != "" && len(c.Vector) <= 300 &&
				(f.CVSSVector == "" || (c.Type == "Primary" && ver >= f.CVSSVersion)) {
				f.CVSSVector, f.CVSSVersion = c.Vector, ver
			}
		}
		f.Confidence = "high"
		for _, rv := range m.RelatedVulnerabilities {
			if f.CVE == "" {
				f.CVE = firstMatch(cveRe, rv.ID)
			}
			for _, c := range rv.CVSS {
				score = max(score, c.Metrics.BaseScore)
			}
		}
		if score > 0 {
			f.CVSS = &score
		}
		switch strings.ToLower(v.Severity) {
		case "critical", "high", "medium", "low":
			f.Severity = strings.ToLower(v.Severity)
		case "negligible":
			f.Severity = "info"
		default:
			f.Severity = FromScore(score)
		}
		if len(v.Fix.Versions) > 0 {
			f.FixedVersion = v.Fix.Versions[0]
		}
		if len(m.Artifact.Locations) > 0 {
			f.FilePath = NormalizePath(m.Artifact.Locations[0].Path)
		}
		id := v.ID
		if f.CVE != "" && f.CVE != v.ID {
			id = f.CVE + " (" + v.ID + ")"
		}
		f.Title = truncate(fmt.Sprintf("%s in %s %s", id, f.PackageName, f.PackageVersion), 300)
		f.Description = truncate(logging.RedactString(v.Description), 4000)
		// Grype names Maven packages by artifact ID only; other tools use
		// group:artifact. The fingerprint uses the full name; the version 1
		// fingerprint is the one of the name Grype reported.
		legacy := LegacyFingerprint(f, "")
		if g, a, ok := mavenPURL(m.Artifact.PURL); ok && a == f.PackageName {
			f.PackageName = g + ":" + a
			f.Title = truncate(fmt.Sprintf("%s in %s %s", id, f.PackageName, f.PackageVersion), 300)
		}
		f.Fingerprint, f.LegacyFingerprint = Fingerprint(f, ""), ""
		if legacy != f.Fingerprint {
			f.LegacyFingerprint = legacy
		}
		out = append(out, f)
	}
	return out, nil
}

// mavenPURL returns the group and artifact of a Maven package URL
// (pkg:maven/<group>/<artifact>@<version>).
func mavenPURL(purl string) (group, artifact string, ok bool) {
	rest, found := strings.CutPrefix(purl, "pkg:maven/")
	if !found {
		return "", "", false
	}
	if i := strings.IndexAny(rest, "@?#"); i >= 0 {
		rest = rest[:i]
	}
	group, artifact, ok = strings.Cut(rest, "/")
	if !ok || group == "" || artifact == "" || strings.Contains(artifact, "/") {
		return "", "", false
	}
	if g, err := url.PathUnescape(group); err == nil {
		group = g
	}
	if a, err := url.PathUnescape(artifact); err == nil {
		artifact = a
	}
	return group, artifact, true
}

// DefaultSecretExclusions are the paths whose secret findings are dropped
// unless a profile turns them off (2.2.2, VALIDATION_REPORT O6): vendored
// dependencies, test fixtures, lockfiles and minified or generated files.
// Their "secrets" are third-party test data, integrity hashes or
// high-entropy minified code; Talisman alone reported 3,430 such findings
// on one repository.
var DefaultSecretExclusions = []string{
	// Vendored and installed dependencies
	"**/node_modules/**", "**/bower_components/**", "**/vendor/**", "**/third_party/**", "**/third-party/**",
	"**/.venv/**", "**/venv/**", "**/site-packages/**", "**/Pods/**", "**/.yarn/**",
	// Test fixtures and snapshots
	"**/testdata/**", "**/fixtures/**", "**/__fixtures__/**", "**/__snapshots__/**", "**/*.snap",
	"**/test/resources/**", "**/tests/resources/**",
	// Lockfiles (integrity hashes, checksums)
	"**/package-lock.json", "**/npm-shrinkwrap.json", "**/yarn.lock", "**/pnpm-lock.yaml", "**/go.sum", "**/Cargo.lock",
	"**/composer.lock", "**/Gemfile.lock", "**/poetry.lock", "**/Pipfile.lock", "**/uv.lock", "**/packages.lock.json",
	"**/gradle.lockfile", "**/Podfile.lock", "**/mix.lock", "**/pubspec.lock", "**/flake.lock",
	// Minified, bundled and source-map files
	"**/*.min.js", "**/*.min.mjs", "**/*.min.css", "**/*-min.js", "**/*.js.map", "**/*.css.map", "**/*.map",
}

// SecretExcluded reports whether a secret finding at path is dropped:
// by the default patterns (when useDefaults) or by the profile's own
// secret exclusions.
func SecretExcluded(path string, useDefaults bool, extra []string) bool {
	if path == "" {
		return false
	}
	return (useDefaults && Excluded(path, DefaultSecretExclusions)) || Excluded(path, extra)
}

// NotRecommended are tools never put in a default or recommended profile
// (an administrator can still add them to a profile of their own):
// Talisman flagged 33 of 39 look-alike files in the secrets benchmark and
// produced thousands of low "base64/hex content" findings per repository in
// the 2.2 validation (VALIDATION_REPORT O6).
var NotRecommended = map[string]bool{"talisman": true}
