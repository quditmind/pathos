package io.github.quditmind.governedcode.service

import com.intellij.openapi.project.Project
import com.intellij.openapi.startup.ProjectActivity

/** Loads the findings when a project opens. */
class GovernedCodeStartupActivity : ProjectActivity {
    override suspend fun execute(project: Project) {
        GovernedCodeProjectService.getInstance(project).start()
    }
}
