# Governed Code for JetBrains IDEs

Shows the open findings that [Governed Code](https://github.com/quditmind/pathos) (open-source ASPM) holds for your repository in IntelliJ IDEA, GoLand, PyCharm, WebStorm and the other IDEs built on the IntelliJ Platform (2025.3 to 2026.3). Same features and rules as the [VS Code extension](../vscode/README.md):

- **Editor annotations** at the finding's file and line: critical/high as errors, medium as warnings, low as weak warnings, info as information (gray dotted underline). **Alt+Enter** offers *Show details* and *Open in Governed Code*.
- **Governed Code tool window**: findings grouped by severity and file, or by file only. Double-click opens the location.
- **Details**: title, severity, status, CWE, risk score, scanner, description, remediation, location and code snippet.
- **Triage**: change the status (with a reason) and request a Human Eye review, with the permissions of your Governed Code account.

## Setup

1. Install the ZIP: **Settings → Plugins → ⚙ → Install Plugin from Disk…** (CI publishes it as the `governedcode-jetbrains-plugin` artifact; releases attach it).
2. In Governed Code, open the user menu → **API tokens (MCP)** and create a token that allows **REST API: read** (view findings) or **REST API: read and write** (also change statuses and request reviews).
3. **Settings → Tools → Governed Code**: set the server URL (https required; http only for `localhost`) and paste the token. The token is stored in the IDE's password safe (OS keychain or KeePass) for that URL only, never in settings files.
4. The repository is detected from the project's git remotes. If it is not, use **Select Repository…** in the tool window or **Tools → Governed Code**.

Actions (tool window, **Tools → Governed Code**, Find Action): *Refresh Findings*, *Toggle Grouping*, *Select Repository…*, *Show Finding Details*, *Open Finding in Governed Code*, *Change Finding Status…*, *Request Human Eye Review…*, *Set API Token…*, *Clear API Token*, *Governed Code Settings…*.

Settings: server URL, API token, refresh interval in minutes (0 = off), max findings (default 5000, at most 20000).

## Privacy

No telemetry. The plugin only talks to the configured Governed Code URL (through the IDE's HTTP proxy settings), sends the token only in the `Authorization` header of those requests, never follows redirects and never logs the token. Untrusted scanner text is never rendered as HTML.

## Build and test

Everything runs in a container (`eclipse-temurin` JDK 21, pinned by digest); only Docker is needed on the host:

```bash
scripts/gradle-jetbrains.sh build          # compile, unit and platform tests, plugin ZIP
scripts/gradle-jetbrains.sh verifyPlugin   # JetBrains Plugin Verifier against IntelliJ IDEA 2025.3 and 2026.3
```

To try the plugin in a sandbox IDE, run `./gradlew runIde` in `ide/jetbrains` with a local JDK 21 (it needs a display, so not in the container).

### UI test in a real IDE (opt-in)

```bash
scripts/jetbrains-ui-test.sh
```

Starts IntelliJ IDEA (the `platformVersion`) with the plugin and the [Remote-Robot](https://github.com/JetBrains/intellij-ui-test-robot) server plugin (`runIdeForUiTests`, port 8082, loopback only) under a virtual display (Xvfb) in a container built from `uitest/Dockerfile` (the pinned JDK image plus Xvfb and git), on a fixture git checkout whose origin is `example-org/demo-app`. The test (`src/uiTest`) then:

1. checks the tool window says the plugin is not configured and that nothing was requested;
2. enters the server URL and the API token in **Settings → Tools → Governed Code** and clicks OK;
3. checks that the repository is detected from the git remote and that both pages of findings are loaded from a stub Governed Code API (`src/uiTest/.../StubGovernedCodeApi.kt`, on 127.0.0.1 in the container, documented response shapes, fictitious data) with the token in every request;
4. checks the tool window tree (severity groups, files, "(no file location)", header with repository and count) and opens a finding by double-click at its line;
5. checks the editor annotations (critical → error, medium → warning, at the reported lines);
6. opens the details dialog (loads the finding with `GET /findings/{id}`);
7. stores a wrong token and checks that the 401 is explained in the tool window.

Screenshots of each step, the IDE log and the Gradle output of the IDE are written to `build/reports/ui-test/`, the JUnit report to `build/reports/tests/uiTest/`. The first run downloads the IDE (about 1.5 GB, cached like the build). The container has no OS keychain (no D-Bus), so the IDE falls back to an in-memory password safe; its log then holds a `PasswordSafeSettings` error ("Failed to connect to D-Bus", "Unable to load library 'secret-1'") that the IDE attributes to Governed Code because the plugin is the first to read the password safe. That is the IDE's fallback, not a plugin failure; on a desktop with a keyring it does not occur. In CI the `jetbrains-ui-test` job runs it on demand: run the CI workflow manually with **jetbrains_ui_test**, or add the label `jetbrains-ui-test` to a pull request.

The ZIP is `build/distributions/governedcode-jetbrains-<version>.zip`. Gradle and the IntelliJ Platform are cached in `~/.cache/governedcode-gradle` (`GOVERNED_CODE_GRADLE_CACHE` sets another directory or a Docker volume); the first build downloads about 3 GB, the verifier IDEs about 3 GB more.

Versions are pinned: Gradle 9.9.1 (wrapper with `distributionSha256Sum`), Kotlin 2.4.21, IntelliJ Platform Gradle Plugin 2.20.1, IntelliJ IDEA 2025.3 as build platform (`gradle.properties`). The plugin uses the Kotlin standard library bundled with the IDE (API version 2.2) and has no third-party runtime dependencies (its JSON parser is built in). Every downloaded artifact is checked against the SHA-256 in `gradle/verification-metadata.xml`; the IntelliJ IDEA archives there are the Linux ones and match the SHA-256 that JetBrains publishes next to each download, so builds verify in the container (Linux); a `./gradlew` run on macOS or Windows downloads other archives and needs `--dependency-verification lenient` or its own entries. After changing a dependency, regenerate the file with `scripts/gradle-jetbrains.sh --write-verification-metadata sha256 build verifyPlugin` and review the diff. The `localIde`, `bundledModule` and `bundledPlugin` entries are generated locally from the verified IDE archive and are trusted.

Tests:

- `GovernedCodeClientTest`: the API client against a local JDK `HttpServer`: pagination, caps, request bodies, error mapping (401, 403 variants, 404, 409, 400/422, 429, 5xx), invalid JSON, unreachable server, timeout, redirects not followed (the redirect target receives nothing), token never in errors.
- `MappingTest`: remote URL normalization and repository matching (same cases as the VS Code extension), severity mapping, paths, status transitions, grouping.
- `DetailsAndGitTest`: HTML escaping of scanner text, `.git/config` and worktree remotes, JSON parser.
- `GovernedCodeExternalAnnotatorTest` (`BasePlatformTestCase`, headless IDE): annotations, severities, ranges and quick fixes in text and XML files.
- `GovernedCodeNotificationTest` (`BasePlatformTestCase`): a repeated message (for example a rejected token on every refresh) replaces the earlier balloon instead of stacking.
- `GovernedCodeUiTest` (`src/uiTest`, opt-in, see above): the plugin in a real IntelliJ IDEA.

Full documentation: the "IDE integration (JetBrains)" page of the Governed Code user guide.

## License

Apache-2.0
