// A small stand-in for the Governed Code REST API on 127.0.0.1, for the UI test. It
// serves the endpoints the plugin calls with the documented shapes
// (docs/api-reference/repositories.md and findings.md), checks the bearer
// token and records every request. The data is fictitious.

package io.github.quditmind.governedcode.uitest

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.Collections

class StubGovernedCodeApi(port: Int, private val token: String) : AutoCloseable {
    data class Request(val method: String, val path: String, val query: Map<String, String>, val authorization: String?, val body: String)

    val requests: MutableList<Request> = Collections.synchronizedList(ArrayList())
    private val server: HttpServer = HttpServer.create(InetSocketAddress("127.0.0.1", port), 0)
    val baseUrl: String = "http://127.0.0.1:$port"

    init {
        server.createContext("/") { ex -> handle(ex) }
        server.start()
    }

    override fun close() = server.stop(0)

    fun requestsTo(path: String): List<Request> = synchronized(requests) { requests.filter { it.path == path } }

    private fun handle(ex: HttpExchange) {
        val query = ex.requestURI.rawQuery.orEmpty().split('&').filter { it.isNotEmpty() }.associate {
            val k = it.substringBefore('=')
            val v = it.substringAfter('=', "")
            URLDecoder.decode(k, StandardCharsets.UTF_8) to URLDecoder.decode(v, StandardCharsets.UTF_8)
        }
        val req = Request(
            ex.requestMethod,
            ex.requestURI.rawPath,
            query,
            ex.requestHeaders.getFirst("Authorization"),
            String(ex.requestBody.readAllBytes(), StandardCharsets.UTF_8),
        )
        requests.add(req)
        val (status, body) = route(req)
        ex.responseHeaders.add("X-Request-Id", "uitest-${requests.size}")
        if (body == null) {
            ex.sendResponseHeaders(status, -1)
        } else {
            val bytes = body.toByteArray(StandardCharsets.UTF_8)
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(status, bytes.size.toLong())
            ex.responseBody.write(bytes)
        }
        ex.close()
    }

    private fun route(r: Request): Pair<Int, String?> {
        if (r.authorization != "Bearer $token") {
            return 401 to """{"error":{"code":"unauthorized","message":"invalid or missing token"},"request_id":"uitest"}"""
        }
        return when {
            r.method == "GET" && r.path == "/api/v1/repositories" ->
                200 to """{"items":[$REPO_OTHER,$REPO],"next_cursor":null}"""
            r.method == "GET" && r.path == "/api/v1/findings" -> {
                if (r.query["repository_id"] != REPO_ID) return 200 to """{"items":[],"next_cursor":null}"""
                // Two pages, to exercise the keyset pagination.
                if (r.query["cursor"] == null) {
                    200 to """{"items":[${FINDINGS.take(2).joinToString(",")}],"next_cursor":"page-2"}"""
                } else {
                    200 to """{"items":[${FINDINGS.drop(2).joinToString(",")}],"next_cursor":null}"""
                }
            }
            r.method == "GET" && r.path.startsWith("/api/v1/findings/") -> {
                val id = r.path.removePrefix("/api/v1/findings/")
                val f = FINDINGS.firstOrNull { it.contains("\"id\":\"$id\"") }
                if (f == null) 404 to """{"error":{"code":"not_found","message":"finding not found"}}""" else 200 to f
            }
            else -> 404 to """{"error":{"code":"not_found","message":"no such endpoint"}}"""
        }
    }

    companion object {
        const val REPO_ID = "0190c0de-5555-7000-8000-000000000042"
        const val REPO_FULL_NAME = "example-org/demo-app"

        private const val REPO = """{"id":"$REPO_ID","repository_key":"QD-REPO-000042","full_name":"$REPO_FULL_NAME",""" +
            """"name":"demo-app","display_name":"Demo app","provider":"github","source_type":"scm",""" +
            """"url":"https://github.com/example-org/demo-app"}"""
        private const val REPO_OTHER = """{"id":"0190c0de-5555-7000-8000-000000000043","repository_key":"QD-REPO-000043",""" +
            """"full_name":"example-org/other","name":"other","provider":"github","source_type":"scm",""" +
            """"url":"https://github.com/example-org/other"}"""

        const val TITLE_SQL = "SQL query built from request input"
        const val TITLE_MD5 = "Weak hash function (MD5)"
        const val TITLE_DEBUG = "Debug mode enabled"
        const val TITLE_DEP = "Vulnerable dependency example-lib 1.0.0"

        private fun finding(id: String, title: String, severity: String, path: String?, line: Int?, extra: String = ""): String =
            """{"id":"$id","repository_id":"$REPO_ID","repository_name":"$REPO_FULL_NAME","title":"$title",""" +
                """"severity":"$severity","status":"open","lifecycle_status":"open","category":"sast","scanner_keys":["opengrep"],""" +
                (if (path != null) """"file_path":"$path",""" else "") +
                (if (line != null) """"start_line":$line,""" else "") +
                """"description":"Fictitious finding of the Governed Code UI test.","risk_score":72.5$extra}"""

        val FINDINGS = listOf(
            finding("0190c0de-0000-7000-8000-000000000001", TITLE_SQL, "critical", "src/app.py", 4, ""","cwe":["CWE-89"],"rule_id":"python.sql-injection""""),
            finding("0190c0de-0000-7000-8000-000000000002", TITLE_MD5, "medium", "src/app.py", 7, ""","cwe":["CWE-328"]"""),
            finding("0190c0de-0000-7000-8000-000000000003", TITLE_DEBUG, "low", "config/settings.xml", 2),
            finding("0190c0de-0000-7000-8000-000000000004", TITLE_DEP, "high", null, null, ""","package_name":"example-lib","package_version":"1.0.0""""),
        )
    }
}
