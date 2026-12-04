// End-to-end UI test of the plugin in a real IDE (opt-in: scripts/jetbrains-ui-test.sh).
// The IDE is started by runIdeForUiTests with the Remote-Robot server plugin and
// the fixture project of the script (a git checkout whose origin is
// example-org/demo-app). The test:
//   1. sees the "not configured" tool window,
//   2. enters the server URL and API token in Settings → Tools → Governed Code,
//   3. checks that the plugin detects the repository from the git remote and
//      loads both pages of findings from the stub API with the token,
//   4. checks the tool window tree and opens a finding by double-click,
//   5. checks the editor annotations (severity, line, message),
//   6. sets a wrong token and checks that the 401 is explained in the tool window.

package io.github.quditmind.governedcode.uitest

import com.intellij.remoterobot.RemoteRobot
import com.intellij.remoterobot.fixtures.CommonContainerFixture
import com.intellij.remoterobot.fixtures.ComponentFixture
import com.intellij.remoterobot.fixtures.JButtonFixture
import com.intellij.remoterobot.fixtures.JTextFieldFixture
import com.intellij.remoterobot.search.locators.byXpath
import com.intellij.remoterobot.utils.Keyboard
import com.intellij.remoterobot.utils.waitFor
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestWatcher
import org.junit.runner.Description
import java.io.File
import java.time.Duration
import javax.imageio.ImageIO

class GovernedCodeUiTest {
    private val robot = RemoteRobot(System.getProperty("governedcode.uitest.robotUrl", "http://127.0.0.1:8082"))
    private val stubPort = System.getProperty("governedcode.uitest.stubPort", "18090").toInt()
    private val reportDir = File(System.getProperty("governedcode.uitest.reportDir", "build/reports/ui-test")).also { it.mkdirs() }
    private lateinit var api: StubGovernedCodeApi

    @get:Rule
    val screenshotOnFailure = object : TestWatcher() {
        override fun failed(e: Throwable?, description: Description) = screenshot("failure-${description.methodName}")
    }

    @Before
    fun setUp() {
        api = StubGovernedCodeApi(stubPort, TOKEN)
    }

    @After
    fun tearDown() {
        // Close any dialog the test left open, then stop the stub.
        runCatching { robot.runJs(CLOSE_DIALOGS_JS, true) }
        api.close()
    }

    private fun step(name: String) = println("[ui-test] $name")

    private fun screenshot(name: String) {
        runCatching { ImageIO.write(robot.getScreenshot(), "png", File(reportDir, "$name.png")) }
            .onFailure { println("[ui-test] screenshot $name failed: $it") }
    }

    @Test
    fun configureLoadAndShowFindings() {
        step("waiting for the project frame and indexing")
        waitFor(Duration.ofMinutes(5), Duration.ofSeconds(2), "the project frame") {
            robot.findAll<ComponentFixture>(byXpath("//div[@class='IdeFrameImpl']")).isNotEmpty()
        }
        waitFor(Duration.ofMinutes(5), Duration.ofSeconds(2), "smart mode") {
            robot.callJs<Boolean>(
                """
                importClass(com.intellij.openapi.project.ProjectManager)
                importClass(com.intellij.openapi.project.DumbService)
                var ps = ProjectManager.getInstance().getOpenProjects();
                ps.length == 1 && !DumbService.isDumb(ps[0])
                """,
            )
        }
        assertEquals("plugin loaded", "true", robot.callJs<String>(PLUGIN_LOADED_JS))
        screenshot("01-project-open")

        step("tool window before configuration")
        robot.runJs(showToolWindowJs("Governed Code"), true)
        waitFor(Duration.ofSeconds(60), Duration.ofSeconds(1), "the 'not configured' text") {
            governedCodeTreeText().contains("Connect to your Governed Code server")
        }
        screenshot("02-not-configured")
        assertTrue("no request before configuration", api.requests.isEmpty())

        step("Settings → Tools → Governed Code: server URL and API token")
        openSettings()
        val dialog = robot.find<CommonContainerFixture>(byXpath("//div[@class='MyDialog' and @title='Settings']"), Duration.ofSeconds(30))
        val urlField = dialog.find(JTextFieldFixture::class.java, byXpath("//div[@class='JBTextField' and @accessiblename='Server URL:']"), Duration.ofSeconds(30))
        urlField.click()
        urlField.text = api.baseUrl
        val tokenField = dialog.find(JTextFieldFixture::class.java, byXpath("//div[@class='JBPasswordField']"), Duration.ofSeconds(10))
        tokenField.click()
        Keyboard(robot).enterText(TOKEN)
        screenshot("03-settings-filled")
        dialog.find(JButtonFixture::class.java, byXpath("//div[@class='JButton' and @text='OK']"), Duration.ofSeconds(10)).click()
        waitFor(Duration.ofSeconds(30), Duration.ofSeconds(1), "the settings dialog to close") {
            robot.findAll<ComponentFixture>(byXpath("//div[@class='MyDialog' and @title='Settings']")).isEmpty()
        }
        assertEquals("stored URL", api.baseUrl, robot.callJs<String>(pluginJs("companion('settings.GovernedCodeSettings').getInstance().getUrl()")))

        step("repository detection and findings (two pages) from the stub API")
        waitFor(Duration.ofSeconds(60), Duration.ofSeconds(1), "two findings requests") { api.requestsTo("/api/v1/findings").size >= 2 }
        val repoReq = api.requestsTo("/api/v1/repositories")
        assertTrue("repositories listed", repoReq.isNotEmpty())
        assertEquals("name", repoReq[0].query["sort"])
        val findingReqs = api.requestsTo("/api/v1/findings")
        assertEquals(StubGovernedCodeApi.REPO_ID, findingReqs[0].query["repository_id"])
        assertEquals("open", findingReqs[0].query["status"])
        assertEquals("page-2", findingReqs[1].query["cursor"])
        assertTrue("bearer token on every request", api.requests.all { it.authorization == "Bearer $TOKEN" })

        step("tool window tree")
        waitFor(Duration.ofSeconds(60), Duration.ofSeconds(1), "the findings in the tool window") {
            val t = governedCodeTreeText()
            t.contains(StubGovernedCodeApi.TITLE_SQL) && t.contains(StubGovernedCodeApi.TITLE_DEP)
        }
        // What the robot sees on screen (the top rows) ...
        val treeText = governedCodeTreeText()
        println("[ui-test] visible tree text: $treeText")
        for (s in listOf("Critical", "src/app.py", "line 4")) assertTrue("visible tree shows '$s'", treeText.contains(s))
        // ... and every row as the plugin's renderer draws it (the tool window is too low for all rows).
        val rows = robot.callJs<String>(TREE_ROWS_JS, true)
        println("[ui-test] tree rows:\n$rows")
        for (s in listOf("Critical  1", "High  1", "Medium  1", "Low  1", "src/app.py  1",
            "config/settings.xml  1", "(no file location)  1", "${StubGovernedCodeApi.TITLE_SQL}  line 4", StubGovernedCodeApi.TITLE_MD5,
            "${StubGovernedCodeApi.TITLE_DEBUG}  line 2", StubGovernedCodeApi.TITLE_DEP)) {
            assertTrue("tree row '$s'", rows.contains(s))
        }
        val header = robot.callJs<String>(HEADER_JS, true)
        println("[ui-test] header: $header")
        assertTrue("header names the repository and count", header.contains("${StubGovernedCodeApi.REPO_FULL_NAME}: 4 open finding(s)"))
        screenshot("04-tool-window")

        step("double-click opens the finding location")
        governedCodeTree().findText(StubGovernedCodeApi.TITLE_SQL).doubleClick()
        waitFor(Duration.ofSeconds(30), Duration.ofSeconds(1), "src/app.py at line 4") {
            robot.callJs<String>(CARET_JS, true) == "app.py:4"
        }

        step("editor annotations")
        var highlights = ""
        waitFor(Duration.ofSeconds(60), Duration.ofSeconds(2), "Governed Code annotations in src/app.py") {
            highlights = robot.callJs<String>(HIGHLIGHTS_JS, true)
            highlights.contains(StubGovernedCodeApi.TITLE_SQL) && highlights.contains(StubGovernedCodeApi.TITLE_MD5)
        }
        println("[ui-test] highlights:\n$highlights")
        val lines = highlights.lines()
        assertTrue("critical at line 4 is an error", lines.any { it == "ERROR|4|[Critical] ${StubGovernedCodeApi.TITLE_SQL} (CWE-89) risk 73" })
        assertTrue("medium at line 7 is a warning", lines.any { it == "WARNING|7|[Medium] ${StubGovernedCodeApi.TITLE_MD5} (CWE-328) risk 73" })
        screenshot("05-editor-annotations")

        step("details request of a finding (Show Finding Details)")
        // The editor annotation's quick fix and the tool window open the same dialog.
        robot.runJs(pluginJs("instance('ui.FindingUi').showDetails(project(), finding('0190c0de-0000-7000-8000-000000000001'))"), true)
        val details = robot.find<CommonContainerFixture>(byXpath("//div[@class='MyDialog' and contains(@title, 'SQL query')]"), Duration.ofSeconds(30))
        waitFor(Duration.ofSeconds(30), Duration.ofSeconds(1), "the details dialog content") {
            details.findAllText().joinToString(" ") { it.text }.contains("CWE-89")
        }
        screenshot("06-details")
        assertTrue("details fetched", api.requestsTo("/api/v1/findings/0190c0de-0000-7000-8000-000000000001").isNotEmpty())
        robot.runJs(CLOSE_DIALOGS_JS, true)

        step("a wrong token is explained (401)")
        openSettings()
        val dialog2 = robot.find<CommonContainerFixture>(byXpath("//div[@class='MyDialog' and @title='Settings']"), Duration.ofSeconds(30))
        dialog2.find(JTextFieldFixture::class.java, byXpath("//div[@class='JBPasswordField']"), Duration.ofSeconds(10)).click()
        Keyboard(robot).enterText("wrong-token")
        dialog2.find(JButtonFixture::class.java, byXpath("//div[@class='JButton' and @text='OK']"), Duration.ofSeconds(10)).click()
        val before = api.requests.size
        robot.runJs(pluginJs("companion('service.GovernedCodeProjectService').getInstance(project()).refresh(true)"), false)
        waitFor(Duration.ofSeconds(60), Duration.ofSeconds(1), "the 401 explanation") {
            api.requests.size > before && robot.callJs<String>(HEADER_JS, true).contains("rejected the API token")
        }
        assertTrue("wrong token was sent", api.requests.drop(before).any { it.authorization == "Bearer wrong-token" })
        // Two refreshes were rejected (settings change and Refresh): one balloon, not two.
        waitFor(Duration.ofSeconds(30), Duration.ofSeconds(1), "the second rejected refresh") {
            api.requests.count { it.authorization == "Bearer wrong-token" } >= 2
        }
        assertEquals("one 'rejected token' balloon", "1", robot.callJs<String>(REJECTED_BALLOONS_JS, true))
        screenshot("07-unauthorized")
        step("done")
    }

    private fun openSettings() {
        robot.runJs(
            """
            importClass(com.intellij.openapi.application.ApplicationManager)
            importClass(com.intellij.openapi.options.ShowSettingsUtil)
            importClass(com.intellij.openapi.project.ProjectManager)
            var p = ProjectManager.getInstance().getOpenProjects()[0];
            ApplicationManager.getApplication().invokeLater(new java.lang.Runnable({
                run: function() { ShowSettingsUtil.getInstance().showSettingsDialog(p, "Governed Code"); }
            }));
            """,
        )
    }

    private fun governedCodeTree(): ComponentFixture =
        robot.find(byXpath("//div[@class='FindingsPanel']//div[@class='Tree']"), Duration.ofSeconds(30))

    private fun governedCodeTreeText(): String = runCatching { governedCodeTree().findAllText().joinToString(" ") { it.text } }.getOrDefault("")

    companion object {
        /** Not a real credential: only the stub API accepts it. */
        const val TOKEN = "governedcode-ui-test-token"

        private const val PLUGIN_ID = "io.github.quditmind.governedcode"

        /**
         * JS with helpers for plugin classes (loaded by the plugin's class loader):
         * companion(n) is the Kotlin companion of class n, instance(n) a Kotlin object,
         * project() the open project and finding(id) a loaded finding.
         */
        private fun pluginJs(expr: String) = """
            importClass(com.intellij.ide.plugins.PluginManagerCore)
            importClass(com.intellij.openapi.extensions.PluginId)
            importClass(com.intellij.openapi.project.ProjectManager)
            var loader = PluginManagerCore.getPlugin(PluginId.getId("$PLUGIN_ID")).getPluginClassLoader();
            function load(n) { return java.lang.Class.forName("io.github.quditmind.governedcode." + n, true, loader); }
            function companion(n) { return load(n).getField("Companion").get(null); }
            function instance(n) { return load(n).getField("INSTANCE").get(null); }
            function project() { return ProjectManager.getInstance().getOpenProjects()[0]; }
            function finding(id) {
                var fs = companion("service.GovernedCodeProjectService").getInstance(project()).getSnapshot().getFindings();
                for (var i = 0; i < fs.size(); i++) if (fs.get(i).getId() == id) return fs.get(i);
                return null;
            }
            String($expr)
        """.trimIndent()

        private val PLUGIN_LOADED_JS = """
            importClass(com.intellij.ide.plugins.PluginManagerCore)
            importClass(com.intellij.openapi.extensions.PluginId)
            var d = PluginManagerCore.getPlugin(PluginId.getId("$PLUGIN_ID"));
            String(d != null && d.isEnabled())
        """.trimIndent()

        private fun showToolWindowJs(id: String) = """
            importClass(com.intellij.openapi.project.ProjectManager)
            importClass(com.intellij.openapi.wm.ToolWindowManager)
            var p = ProjectManager.getInstance().getOpenProjects()[0];
            ToolWindowManager.getInstance(p).getToolWindow("$id").show(null);
        """.trimIndent()

        /** Text of the label above the tree (repository, count, error). */
        private val HEADER_JS = """
            importClass(com.intellij.openapi.project.ProjectManager)
            importClass(com.intellij.openapi.wm.ToolWindowManager)
            importClass(com.intellij.util.ui.UIUtil)
            var p = ProjectManager.getInstance().getOpenProjects()[0];
            var c = ToolWindowManager.getInstance(p).getToolWindow("Governed Code").getContentManager().getContent(0).getComponent();
            var labels = UIUtil.findComponentsOfType(c, com.intellij.ui.components.JBLabel);
            var out = [];
            for (var i = 0; i < labels.size(); i++) if (labels.get(i).isVisible() && labels.get(i).getText()) out.push(labels.get(i).getText());
            String(out.join(" | "))
        """.trimIndent()

        /** Every row of the Governed Code tree, rendered by the plugin's cell renderer. */
        private val TREE_ROWS_JS = """
            importClass(com.intellij.openapi.project.ProjectManager)
            importClass(com.intellij.openapi.wm.ToolWindowManager)
            importClass(com.intellij.util.ui.UIUtil)
            var p = ProjectManager.getInstance().getOpenProjects()[0];
            var c = ToolWindowManager.getInstance(p).getToolWindow("Governed Code").getContentManager().getContent(0).getComponent();
            var tree = UIUtil.findComponentOfType(c, javax.swing.JTree);
            var out = [];
            for (var r = 0; r < tree.getRowCount(); r++) {
                var node = tree.getPathForRow(r).getLastPathComponent();
                var comp = tree.getCellRenderer().getTreeCellRendererComponent(tree, node, false, true, tree.getModel().isLeaf(node), r, false);
                out.push(String(comp.getCharSequence(false)));
            }
            String(out.join("\n"))
        """.trimIndent()

        private val CARET_JS = """
            importClass(com.intellij.openapi.project.ProjectManager)
            importClass(com.intellij.openapi.fileEditor.FileEditorManager)
            var p = ProjectManager.getInstance().getOpenProjects()[0];
            var ed = FileEditorManager.getInstance(p).getSelectedTextEditor();
            String(ed == null ? "" : ed.getVirtualFile().getName() + ":" + (ed.getCaretModel().getLogicalPosition().line + 1))
        """.trimIndent()

        /** severity|line|description of every highlight of the selected editor. */
        private val HIGHLIGHTS_JS = """
            importClass(com.intellij.openapi.project.ProjectManager)
            importClass(com.intellij.openapi.fileEditor.FileEditorManager)
            importClass(com.intellij.codeInsight.daemon.impl.DaemonCodeAnalyzerImpl)
            importClass(com.intellij.lang.annotation.HighlightSeverity)
            var p = ProjectManager.getInstance().getOpenProjects()[0];
            var ed = FileEditorManager.getInstance(p).getSelectedTextEditor();
            var out = [];
            if (ed != null) {
                var doc = ed.getDocument();
                var hs = DaemonCodeAnalyzerImpl.getHighlights(doc, HighlightSeverity.INFORMATION, p);
                for (var i = 0; i < hs.size(); i++) {
                    var h = hs.get(i);
                    if (h.getDescription() != null) out.push(h.getSeverity().getName() + "|" + (doc.getLineNumber(h.getStartOffset()) + 1) + "|" + h.getDescription());
                }
            }
            String(out.join("\n"))
        """.trimIndent()

        /** Number of shown, unexpired Governed Code notifications about the rejected token. */
        private val REJECTED_BALLOONS_JS = """
            importClass(com.intellij.openapi.project.ProjectManager)
            importClass(com.intellij.notification.NotificationsManager)
            var p = ProjectManager.getInstance().getOpenProjects()[0];
            var ns = NotificationsManager.getNotificationsManager().getNotificationsOfType(com.intellij.notification.Notification, p);
            var n = 0;
            for (var i = 0; i < ns.length; i++) {
                if (ns[i].getGroupId() == "Governed Code" && !ns[i].isExpired() && ns[i].getContent().indexOf("rejected the API token") >= 0) n++;
            }
            String(n)
        """.trimIndent()

        private val CLOSE_DIALOGS_JS = """
            importClass(com.intellij.openapi.ui.DialogWrapper)
            var ws = java.awt.Window.getWindows();
            for (var i = 0; i < ws.length; i++) {
                var w = ws[i];
                if (w.isShowing() && w instanceof javax.swing.JDialog) {
                    var dw = DialogWrapper.findInstance(w.getContentPane());
                    if (dw != null) dw.close(DialogWrapper.CANCEL_EXIT_CODE);
                }
            }
        """.trimIndent()
    }
}
