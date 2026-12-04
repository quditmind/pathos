// Actions of the tool window toolbar, the finding context menu and
// Tools → Governed Code (also reachable through Find Action).

package io.github.quditmind.governedcode.actions

import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnAction
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.options.ShowSettingsUtil
import com.intellij.openapi.project.DumbAware
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.InputValidatorEx
import com.intellij.openapi.ui.Messages
import com.intellij.notification.NotificationType
import io.github.quditmind.governedcode.api.Finding
import io.github.quditmind.governedcode.service.GovernedCodeProjectService
import io.github.quditmind.governedcode.settings.GovernedCodeConfigurable
import io.github.quditmind.governedcode.settings.GovernedCodeSettingsListener
import io.github.quditmind.governedcode.settings.TokenStore
import io.github.quditmind.governedcode.ui.FindingUi
import io.github.quditmind.governedcode.ui.RepositoryChooser

abstract class GovernedCodeAction : AnAction(), DumbAware {
    override fun getActionUpdateThread(): ActionUpdateThread = ActionUpdateThread.BGT

    override fun update(e: AnActionEvent) {
        e.presentation.isEnabledAndVisible = e.project != null
    }
}

class RefreshAction : GovernedCodeAction() {
    override fun actionPerformed(e: AnActionEvent) {
        e.project?.let { GovernedCodeProjectService.getInstance(it).refresh(true) }
    }
}

class ToggleGroupingAction : GovernedCodeAction() {
    override fun actionPerformed(e: AnActionEvent) {
        e.project?.let { GovernedCodeProjectService.getInstance(it).toggleGrouping() }
    }
}

class SelectRepositoryAction : GovernedCodeAction() {
    override fun actionPerformed(e: AnActionEvent) {
        e.project?.let { RepositoryChooser.choose(it) }
    }
}

class OpenSettingsAction : GovernedCodeAction() {
    override fun update(e: AnActionEvent) {
        e.presentation.isEnabledAndVisible = true
    }

    override fun actionPerformed(e: AnActionEvent) {
        ShowSettingsUtil.getInstance().showSettingsDialog(e.project, GovernedCodeConfigurable::class.java)
    }
}

class SetTokenAction : GovernedCodeAction() {
    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        setToken(project)
    }

    companion object {
        fun setToken(project: Project) {
            val service = GovernedCodeProjectService.getInstance(project)
            val base = service.baseUrlOrNull()
            if (base == null) {
                Messages.showWarningDialog(project, "Set the Governed Code server URL in Settings → Tools → Governed Code first.", "Governed Code")
                ShowSettingsUtil.getInstance().showSettingsDialog(project, GovernedCodeConfigurable::class.java)
                return
            }
            val token = Messages.showPasswordDialog(
                project,
                "Paste a Governed Code REST API token for $base (user menu → API tokens (MCP): \"REST API: read\" to view findings, " +
                    "\"read and write\" to change status or request reviews). It is stored in the IDE password safe.",
                "Governed Code API Token",
                null,
                object : InputValidatorEx {
                    override fun getErrorText(inputString: String): String? = when {
                        inputString.isBlank() -> "Enter the token"
                        inputString.trim().any { it.isWhitespace() } -> "The token must not contain spaces"
                        else -> null
                    }
                },
            )?.trim()
            if (token.isNullOrEmpty()) return
            ApplicationManager.getApplication().executeOnPooledThread {
                TokenStore.set(base, token)
                ApplicationManager.getApplication().messageBus.syncPublisher(GovernedCodeSettingsListener.TOPIC)
                    .settingsChanged(urlChanged = false, intervalChanged = false)
            }
        }
    }
}

class ClearTokenAction : GovernedCodeAction() {
    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val service = GovernedCodeProjectService.getInstance(project)
        val base = service.baseUrlOrNull()
        if (base == null) {
            service.notify("The Governed Code server URL is not set; there is no token to clear.", NotificationType.INFORMATION)
            return
        }
        ApplicationManager.getApplication().executeOnPooledThread {
            TokenStore.clear(base)
            service.notify("Governed Code API token for $base removed.", NotificationType.INFORMATION)
            ApplicationManager.getApplication().messageBus.syncPublisher(GovernedCodeSettingsListener.TOPIC)
                .settingsChanged(urlChanged = false, intervalChanged = false)
        }
    }
}

/** Actions on one finding: the tree selection, or a popup to pick one. */
abstract class FindingAction(private val title: String) : GovernedCodeAction() {
    abstract fun run(project: Project, finding: Finding)

    override fun actionPerformed(e: AnActionEvent) = FindingUi.withFinding(e, title) { p, f -> run(p, f) }
}

class OpenFindingAction : FindingAction("Governed Code: Open Finding") {
    override fun run(project: Project, finding: Finding) = FindingUi.openFinding(project, finding)
}

class ShowDetailsAction : FindingAction("Governed Code: Finding Details") {
    override fun run(project: Project, finding: Finding) = FindingUi.showDetails(project, finding)
}

class OpenInGovernedCodeAction : FindingAction("Governed Code: Open Finding in Governed Code") {
    override fun run(project: Project, finding: Finding) = FindingUi.openInGovernedCode(project, finding)
}

class ChangeStatusAction : FindingAction("Governed Code: Change Finding Status") {
    override fun run(project: Project, finding: Finding) = FindingUi.changeStatus(project, finding)
}

class RequestReviewAction : FindingAction("Governed Code: Request Human Eye Review") {
    override fun run(project: Project, finding: Finding) = FindingUi.requestReview(project, finding)
}
