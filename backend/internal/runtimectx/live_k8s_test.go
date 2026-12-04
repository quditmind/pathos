//go:build live

package runtimectx

// Live test of the runtime context against a real Kubernetes cluster and a
// real OCI registry. Opt-in only: it is compiled with -tags live and is run
// by scripts/test-live-k8s.sh (make test-live-k8s), which creates a
// throwaway kind cluster and a TLS registry with basic auth, deploys the
// fixture workloads, writes a kubeconfig for the least-privilege
// governedcode-reader service account (deploy/kubernetes), and deletes everything
// afterwards.
//
// Environment (set by the script):
//
//	GOVERNED_CODE_LIVE_KUBECONFIG        kubeconfig of the governedcode-reader service account
//	GOVERNED_CODE_LIVE_NOPERM_KUBECONFIG kubeconfig of a service account without any role
//	GOVERNED_CODE_LIVE_REGISTRY          https://host:port of the registry
//	GOVERNED_CODE_LIVE_REGISTRY_CA       path to the registry's CA certificate (PEM)
//	GOVERNED_CODE_LIVE_REGISTRY_USER / GOVERNED_CODE_LIVE_REGISTRY_PASSWORD
//	GOVERNED_CODE_LIVE_NAMESPACE         namespace of the fixture workloads
//
// The HTTP clients are the production ones: Service.client applies the
// outbound network policy (private addresses only with allow_private), and
// the TLS configuration comes from the kubeconfig / the CA bundle.

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"governedcode/internal/scm"
)

func liveEnv(t *testing.T, k string) string {
	t.Helper()
	v := os.Getenv(k)
	if v == "" {
		t.Skipf("%s is not set (run scripts/test-live-k8s.sh)", k)
	}
	return v
}

// liveKube builds the client exactly as syncCluster does.
func liveKube(t *testing.T, kubeconfigPath string) *KubeClient {
	t.Helper()
	raw, err := os.ReadFile(kubeconfigPath)
	if err != nil {
		t.Fatal(err)
	}
	creds, err := ParseKubeconfig(raw, "")
	if err != nil {
		t.Fatalf("ParseKubeconfig: %v", err)
	}
	if creds.Token == "" || creds.CAData == "" {
		t.Fatalf("expected a service-account token and an inline CA, got token=%v ca=%v", creds.Token != "", creds.CAData != "")
	}
	u, err := (scm.NetPolicy{AllowPrivate: true, OrgChosen: true}).ValidateBaseURL(creds.Server)
	if err != nil {
		t.Fatalf("ValidateBaseURL(allow_private): %v", err)
	}
	tlsCfg, err := creds.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	return &KubeClient{Base: u, HTTP: (&Service{}).client(true, tlsCfg), Token: creds.Token}
}

func liveCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

func findWorkload(inv Inventory, ns, kind, name string) *Workload {
	for i := range inv.Workloads {
		w := &inv.Workloads[i]
		if w.Namespace == ns && w.Kind == kind && w.Name == name {
			return w
		}
	}
	return nil
}

// TestLiveClusterCheckAndInventory: the health check probes (version and a
// single-item list per kind) and a full inventory with the shipped
// least-privilege ClusterRole.
func TestLiveClusterCheckAndInventory(t *testing.T) {
	kc := liveKube(t, liveEnv(t, "GOVERNED_CODE_LIVE_KUBECONFIG"))
	ns := liveEnv(t, "GOVERNED_CODE_LIVE_NAMESPACE")
	ctx := liveCtx(t)

	// Without allow_private the API server (a private docker-network
	// address) is refused when connecting (the URL check alone cannot know
	// what a name resolves to).
	tlsCfg := kc.HTTP.Transport.(*http.Transport).TLSClientConfig
	public := &KubeClient{Base: kc.Base, HTTP: (&Service{}).client(false, tlsCfg), Token: kc.Token}
	if _, err := public.Version(ctx); !errors.Is(err, scm.ErrBlockedAddress) {
		t.Errorf("without allow_private: want ErrBlockedAddress, got %v", err)
	} else {
		t.Logf("without allow_private: %v", err)
	}

	v, err := kc.Version(ctx)
	if err != nil {
		t.Fatalf("Version: %v", err)
	}
	t.Logf("API server %s", v)
	for _, r := range Resources {
		if err := kc.Probe(ctx, r, ""); err != nil {
			t.Errorf("Probe %s: %v (the ClusterRole should grant it)", r.Plural, err)
		}
	}

	// Small pages so pagination (metadata.continue) is exercised for real.
	kc.PageSize = 2
	raw, warnings, err := kc.Collect(ctx, nil)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(warnings) > 0 {
		t.Errorf("unexpected warnings with the full ClusterRole: %v", warnings)
	}
	if len(raw["Pod"]) < 3 || len(raw["Namespace"]) < 4 {
		t.Fatalf("too few objects: %d pods, %d namespaces", len(raw["Pod"]), len(raw["Namespace"]))
	}
	inv := Build(raw)
	if inv.Skipped != 0 {
		t.Errorf("Build skipped %d objects", inv.Skipped)
	}
	for _, w := range inv.Workloads {
		if w.Namespace == ns {
			t.Logf("workload %s replicas=%v ready=%v privileged=%v root=%q internet=%v images=%+v exposure=%+v netpol=%v",
				w.Key(), deref(w.Replicas), deref(w.Ready), w.Privileged, w.RunAsRoot, w.InternetExposed, w.Images, w.Exposure, w.NetworkPolicies)
		}
	}

	web := findWorkload(inv, ns, "Deployment", "web")
	if web == nil {
		t.Fatal("Deployment web not in the inventory")
	}
	if len(web.PodNames) != 2 || web.Ready == nil || *web.Ready != 2 {
		t.Errorf("web: pods %v ready %v, want 2 running pods", web.PodNames, deref(web.Ready))
	}
	if len(web.Images) != 1 || !ValidDigest(web.Images[0].Ref.Digest) {
		t.Errorf("web: want one image with the running digest, got %+v", web.Images)
	}
	if !slices.ContainsFunc(web.Exposure, func(x Exposure) bool { return x.Via == "nodeport" }) ||
		!slices.ContainsFunc(web.Exposure, func(x Exposure) bool { return x.Via == "ingress" && x.Host == "live.governedcode.test" }) {
		t.Errorf("web: want nodeport and ingress exposure, got %+v", web.Exposure)
	}
	if !slices.Contains(web.NetworkPolicies, "web-ingress") {
		t.Errorf("web: NetworkPolicy web-ingress not linked, got %v", web.NetworkPolicies)
	}
	if web.Privileged {
		t.Error("web is not privileged")
	}

	priv := findWorkload(inv, ns, "Pod", "privileged")
	if priv == nil || !priv.Privileged || priv.RunAsRoot != "yes" {
		t.Errorf("bare privileged pod: got %+v", priv)
	}
	idx := findWorkload(inv, ns, "Deployment", "pause-index")
	if idx == nil || len(idx.Images) != 1 || !ValidDigest(idx.Images[0].Ref.Digest) {
		t.Errorf("pause-index: got %+v", idx)
	}
	if cj := findWorkload(inv, ns, "CronJob", "nightly"); cj == nil || len(cj.Images) == 0 {
		t.Errorf("suspended CronJob nightly: got %+v", cj)
	}
	if sts := findWorkload(inv, ns, "StatefulSet", "store"); sts == nil {
		t.Error("StatefulSet store not in the inventory")
	}

	// Namespaced mode (RoleBinding-style configuration): only that namespace.
	raw2, warnings2, err := kc.Collect(ctx, []string{ns})
	if err != nil {
		t.Fatalf("Collect(%s): %v", ns, err)
	}
	if len(warnings2) > 0 {
		t.Errorf("namespaced warnings: %v", warnings2)
	}
	inv2 := Build(raw2)
	for _, w := range inv2.Workloads {
		if w.Namespace != ns {
			t.Errorf("namespaced inventory contains %s", w.Key())
		}
	}
	if findWorkload(inv2, ns, "Deployment", "web") == nil {
		t.Error("namespaced inventory lacks web")
	}
}

func deref(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

// TestLiveClusterDenied: a valid token without any role gets 403 on every
// list; the inventory fails with ErrNothingReadable (cluster-wide and
// namespace-scoped) instead of storing an empty partial inventory.
func TestLiveClusterDenied(t *testing.T) {
	kc := liveKube(t, liveEnv(t, "GOVERNED_CODE_LIVE_NOPERM_KUBECONFIG"))
	ctx := liveCtx(t)
	var ae *APIError
	err := kc.Probe(ctx, Resources[1], "")
	if !errors.As(err, &ae) || ae.Status != http.StatusForbidden {
		t.Fatalf("Probe pods without a role: want 403, got %v", err)
	}
	for _, nss := range [][]string{nil, {liveEnv(t, "GOVERNED_CODE_LIVE_NAMESPACE")}} {
		_, warnings, err := kc.Collect(ctx, nss)
		if !errors.Is(err, ErrNothingReadable) || len(warnings) == 0 {
			t.Errorf("Collect(%v) without a role: want ErrNothingReadable with 403 warnings, got %v (%d warnings)", nss, err, len(warnings))
		}
	}
}

// TestLiveClusterBadToken: a wrong token is a 401 and aborts the inventory.
func TestLiveClusterBadToken(t *testing.T) {
	kc := liveKube(t, liveEnv(t, "GOVERNED_CODE_LIVE_KUBECONFIG"))
	kc.Token = "not-a-valid-token"
	_, _, err := kc.Collect(liveCtx(t), nil)
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusUnauthorized {
		t.Fatalf("want 401, got %v", err)
	}
}

// TestLiveClusterWrongCA: an API server certificate not signed by the
// configured CA is refused (TLS verification is on).
func TestLiveClusterWrongCA(t *testing.T) {
	raw, err := os.ReadFile(liveEnv(t, "GOVERNED_CODE_LIVE_KUBECONFIG"))
	if err != nil {
		t.Fatal(err)
	}
	creds, err := ParseKubeconfig(raw, "")
	if err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(liveEnv(t, "GOVERNED_CODE_LIVE_REGISTRY_CA"))
	if err != nil {
		t.Fatal(err)
	}
	creds.CAData = string(ca) // the registry's CA, not the cluster's
	tlsCfg, err := creds.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(creds.Server)
	kc := &KubeClient{Base: u, HTTP: (&Service{}).client(true, tlsCfg), Token: creds.Token}
	if _, err := kc.Version(liveCtx(t)); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("want a certificate verification error, got %v", err)
	}
}

func liveRegistry(t *testing.T) *RegistryClient {
	t.Helper()
	base := liveEnv(t, "GOVERNED_CODE_LIVE_REGISTRY")
	ca, err := os.ReadFile(liveEnv(t, "GOVERNED_CODE_LIVE_REGISTRY_CA"))
	if err != nil {
		t.Fatal(err)
	}
	u, err := (scm.NetPolicy{AllowPrivate: true, OrgChosen: true}).ValidateBaseURL(base)
	if err != nil {
		t.Fatalf("ValidateBaseURL: %v", err)
	}
	tlsCfg, err := registryTLS(string(ca))
	if err != nil {
		t.Fatal(err)
	}
	return &RegistryClient{
		Base: u, HTTP: (&Service{}).client(true, tlsCfg), Auth: "basic",
		Username: liveEnv(t, "GOVERNED_CODE_LIVE_REGISTRY_USER"), Secret: liveEnv(t, "GOVERNED_CODE_LIVE_REGISTRY_PASSWORD"),
		MinInterval: 50 * time.Millisecond, MaxTags: 10,
	}
}

// TestLiveRegistryAndMatch: the registry inventory (ping, tags, manifest,
// image index, config labels) and the match of the running digests from
// the cluster against the registry digests, as the linker does.
func TestLiveRegistryAndMatch(t *testing.T) {
	rc := liveRegistry(t)
	ns := liveEnv(t, "GOVERNED_CODE_LIVE_NAMESPACE")
	ctx := liveCtx(t)
	if err := rc.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	tags, truncated, err := rc.Tags(ctx, "live/app", 10)
	if err != nil || truncated || !slices.Contains(tags, "1") || !slices.Contains(tags, "2") {
		t.Fatalf("Tags(live/app) = %v %v %v", tags, truncated, err)
	}
	// Link pagination of tags/list.
	if two, trunc, err := rc.Tags(ctx, "live/app", 1); err != nil || len(two) != 1 || !trunc {
		t.Errorf("Tags(max 1) = %v %v %v", two, trunc, err)
	}
	app, err := rc.Image(ctx, "live/app", "1")
	if err != nil {
		t.Fatalf("Image(live/app:1): %v", err)
	}
	t.Logf("live/app:1 = %+v", app)
	if app.SourceURL != "https://github.com/quditmind/governedcode-live-fixture" || app.Revision != "0123456789abcdef0123456789abcdef01234567" {
		t.Errorf("labels not read: %+v", app)
	}
	idx, err := rc.Image(ctx, "live/pause", "3.10")
	if err != nil {
		t.Fatalf("Image(live/pause:3.10): %v", err)
	}
	t.Logf("live/pause:3.10 = %+v", idx)
	if !strings.Contains(idx.MediaType, "index") && !strings.Contains(idx.MediaType, "list") {
		t.Errorf("live/pause:3.10 should be an image index, got %q", idx.MediaType)
	}
	if _, err := rc.Image(ctx, "live/app", "missing"); err == nil {
		t.Error("missing tag: want 404")
	}

	// Wrong password: 401.
	bad := liveRegistry(t)
	bad.Secret = "wrong"
	if _, _, err := bad.Tags(ctx, "live/app", 10); err == nil {
		t.Error("wrong password: want an error")
	} else {
		t.Logf("wrong password: %v", err)
	}

	// Match: the digests the kubelet reports equal the registry digests.
	kc := liveKube(t, liveEnv(t, "GOVERNED_CODE_LIVE_KUBECONFIG"))
	raw, _, err := kc.Collect(ctx, []string{ns})
	if err != nil {
		t.Fatal(err)
	}
	inv := Build(raw)
	host := RegistryHost(os.Getenv("GOVERNED_CODE_LIVE_REGISTRY"))
	check := func(name, repo string, img RegistryImage) {
		w := findWorkload(inv, ns, "Deployment", name)
		if w == nil || len(w.Images) == 0 {
			t.Errorf("%s: no workload or image", name)
			return
		}
		running := w.Images[0].Ref
		if running.Registry != host || running.Repository != repo {
			t.Errorf("%s: running ref %s, want %s/%s", name, running, host, repo)
		}
		target := ImageRef{Registry: host, Repository: repo, Tag: img.Tag, Digest: img.Digest}
		basis, detail, ok := MatchTarget(running, target, nil)
		if !ok || basis != "digest" {
			t.Errorf("%s: running %s vs registry %s: no digest match (%q %q)", name, running, img.Digest, basis, detail)
		} else {
			t.Logf("%s: %s", name, detail)
		}
	}
	check("web", "live/app", app)
	check("pause-index", "live/pause", idx)

	// The other tag of live/app is a different build: no link.
	app2, err := rc.Image(ctx, "live/app", "2")
	if err != nil {
		t.Fatal(err)
	}
	if app2.Digest == app.Digest {
		t.Fatal("live/app:2 should be a different image")
	}
	if w := findWorkload(inv, ns, "Deployment", "web"); w != nil && len(w.Images) > 0 {
		if _, _, ok := MatchTarget(w.Images[0].Ref, ImageRef{Registry: host, Repository: "live/app", Tag: "2", Digest: app2.Digest}, nil); ok {
			t.Error("web must not match live/app:2")
		}
	}
}
