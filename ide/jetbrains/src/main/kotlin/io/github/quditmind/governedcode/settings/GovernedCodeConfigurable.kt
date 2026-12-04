// Settings → Tools → Governed Code: server URL, API token (PasswordSafe), refresh
// interval and the maximum number of findings.

package io.github.quditmind.governedcode.settings

import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.application.ModalityState
import com.intellij.openapi.options.ConfigurationException
import com.intellij.openapi.options.SearchableConfigurable
import com.intellij.ui.components.JBLabel
import com.intellij.ui.components.JBPasswordField
import com.intellij.ui.components.JBTextField
import com.intellij.ui.dsl.builder.AlignX
import com.intellij.ui.dsl.builder.panel
import com.intellij.util.ui.JBUI
import io.github.quditmind.governedcode.api.GovernedCodeConfigException
import io.github.quditmind.governedcode.api.validateBaseUrl
import javax.swing.JButton
import javax.swing.JComponent
import javax.swing.JSpinner
import javax.swing.SpinnerNumberModel

class GovernedCodeConfigurable : SearchableConfigurable {
    private val urlField = JBTextField()
    private val tokenField = JBPasswordField()
    private val tokenStatus = JBLabel()
    private val clearButton = JButton("Clear Stored Token")
    private val intervalSpinner = JSpinner(SpinnerNumberModel(0, 0, 1440, 1))
    private val maxSpinner = JSpinner(SpinnerNumberModel(GovernedCodeSettings.DEFAULT_MAX_FINDINGS, 1, GovernedCodeSettings.MAX_FINDINGS_LIMIT, 100))

    @Volatile
    private var clearRequested = false

    override fun getId(): String = ID

    override fun getDisplayName(): String = "Governed Code"

    override fun createComponent(): JComponent {
        tokenField.emptyText.text = "governedcode_pat_…  (leave empty to keep the stored token)"
        clearButton.addActionListener {
            clearRequested = true
            tokenField.text = ""
            tokenStatus.text = "The stored token will be removed when you apply."
        }
        return panel {
            row("Server URL:") {
                cell(urlField).align(AlignX.FILL)
                    .comment("For example https://governedcode.example.com. https is required; plain http only for localhost.")
            }
            row("API token:") {
                cell(tokenField).align(AlignX.FILL)
                    .comment(
                        "Create it in Governed Code: user menu → API tokens (MCP). \"REST API: read\" shows findings; " +
                            "\"REST API: read and write\" also changes statuses and requests reviews. " +
                            "Stored in the IDE password safe for this URL only, never in settings files.",
                    )
            }
            row("") {
                cell(tokenStatus)
                cell(clearButton)
            }
            row("Refresh every:") {
                cell(intervalSpinner)
                label("minutes (0 = only on startup and on Refresh)")
            }
            row("Max findings:") {
                cell(maxSpinner)
                label("open findings loaded for the repository, highest severity first")
            }
        }.also { it.border = JBUI.Borders.empty(4) }
    }

    override fun isModified(): Boolean {
        val s = GovernedCodeSettings.getInstance()
        return urlField.text.trim() != s.url ||
            tokenField.password.isNotEmpty() ||
            clearRequested ||
            intervalSpinner.value != s.refreshIntervalMinutes ||
            maxSpinner.value != s.maxFindings
    }

    override fun apply() {
        val url = urlField.text.trim()
        val base = if (url.isEmpty()) {
            null
        } else {
            try {
                validateBaseUrl(url)
            } catch (e: GovernedCodeConfigException) {
                throw ConfigurationException(e.message, "Governed Code")
            }
        }
        val token = String(tokenField.password).trim()
        if (token.isNotEmpty() && base == null) throw ConfigurationException("Set the server URL before the API token.", "Governed Code")
        if (token.any { it.isWhitespace() }) throw ConfigurationException("The token must not contain spaces.", "Governed Code")
        val clear = clearRequested
        val oldBase = currentBase()
        // Keychain writes happen off the EDT; the settings change is published afterwards.
        ApplicationManager.getApplication().executeOnPooledThread {
            if (clear) (oldBase ?: base)?.let { TokenStore.clear(it) }
            if (token.isNotEmpty() && base != null) TokenStore.set(base, token)
            ApplicationManager.getApplication().invokeLater({
                GovernedCodeSettings.getInstance().update(url, intervalSpinner.value as Int, maxSpinner.value as Int)
            }, ModalityState.any())
        }
        tokenField.text = ""
        clearRequested = false
        loadTokenStatus(base)
    }

    override fun reset() {
        val s = GovernedCodeSettings.getInstance()
        urlField.text = s.url
        tokenField.text = ""
        clearRequested = false
        intervalSpinner.value = s.refreshIntervalMinutes
        maxSpinner.value = s.maxFindings
        loadTokenStatus(currentBase())
    }

    private fun currentBase(): String? = try {
        validateBaseUrl(GovernedCodeSettings.getInstance().url)
    } catch (_: GovernedCodeConfigException) {
        null
    }

    private fun loadTokenStatus(base: String?) {
        if (base == null) {
            tokenStatus.text = "No token stored (set the server URL first)."
            clearButton.isEnabled = false
            return
        }
        tokenStatus.text = "Checking the password safe…"
        ApplicationManager.getApplication().executeOnPooledThread {
            val has = TokenStore.get(base) != null
            ApplicationManager.getApplication().invokeLater({
                tokenStatus.text = if (has) "A token is stored for $base." else "No token is stored for $base."
                clearButton.isEnabled = has
            }, ModalityState.any())
        }
    }

    companion object {
        const val ID = "io.github.quditmind.governedcode.settings"
    }
}
