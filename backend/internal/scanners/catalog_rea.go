package scanners

// pathos-rea: reverse engineering, static tier (Governed Code 3.0 M10,
// docs/aspm/GOVERNED_CODE_REVERSE_ENGINEERING.md). It runs in the worker-rea family
// image, always inside the sandbox runner (no network, its own UID, no
// worker token), and never executes the artifact. It analyses an uploaded
// build artifact with radare2, binwalk and, when installed and enabled,
// Ghidra (headless), Jadx and ILSpy; its JSON output (governedcode.rea/v1) is a
// set of normalised facts stored as a binary graph in the CodeGraph store
// by the rea package, not findings. It is never part of a scan profile or a
// target's tool selection: analyses start from Binary analysis (trigger
// "rea", a per-organization system profile) and only for artifacts that
// pass the input policy.

// GovernedCodeREA is the reverse-engineering analysis tool.
const GovernedCodeREA = "pathos-rea"

// GovernedCodeREVM is the dynamic analysis of the sandbox tier (Governed Code 3.1 M11):
// it runs in the worker-rea-vm family image, whose sandbox runner boots a
// throwaway KVM virtual machine per analysis and executes the artifact only
// inside it (strace, Frida, Qiling). Its JSON output
// (governedcode.rea.dynamic/v1) is a trace stored by the rea package, not
// findings; behaviours become proposals a person decides on.
const GovernedCodeREVM = "pathos-revm"

func init() {
	iacscaUpsert(
		s(GovernedCodeREA, "Governed Code reverse engineering (pathos-rea)", "other", "Apache-2.0", "use", "rea", format("json"),
			func(sc *Scanner) { sc.AdapterAvailable, sc.TargetOnly, sc.Targets = true, true, []string{"binary"} },
			home("https://github.com/quditmind/pathos"),
			note("worker-rea image, sandbox runner only (static tier: the artifact is never executed): sections, functions, imports, "+
				"strings (secrets redacted), call graph and firmware contents with radare2 (LGPL-3.0) and binwalk (MIT); Ghidra headless "+
				"(Apache-2.0), Jadx (Apache-2.0) and ILSpy (MIT) when built in. Output is stored as a binary graph, no findings")),
		s(GovernedCodeREVM, "Governed Code dynamic analysis (pathos-revm)", "other", "Apache-2.0", "use", "rea-vm", format("json"),
			func(sc *Scanner) { sc.AdapterAvailable, sc.TargetOnly, sc.Targets = true, true, []string{"binary"} },
			home("https://github.com/quditmind/pathos"),
			note("worker-rea-vm image, sandbox tier: the artifact runs only in a throwaway KVM virtual machine (QEMU microvm, no network by "+
				"default, read-only guest image) and is traced with strace (LGPL-2.1+), Frida (wxWindows Library Licence 3.1) and Qiling "+
				"(GPL-2.0, in the guest image only). Output is a trace with behaviour proposals, no findings")),
	)
}

// IsREATool reports whether a scanner's output is a reverse-engineering
// document (stored by the rea package, not parsed into findings).
func IsREATool(key string) bool { return key == GovernedCodeREA || key == GovernedCodeREVM }
