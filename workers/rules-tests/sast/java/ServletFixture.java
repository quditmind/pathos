// Test fixture for workers/rules/governedcode-sast-java.yml (Servlet API). Not compiled.
package fixture;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.PrintWriter;
import java.net.URL;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;
import org.apache.commons.io.FilenameUtils;
import org.owasp.encoder.Encode;
import org.springframework.web.util.HtmlUtils;

public class ServletFixture extends HttpServlet {
    private static final String BASE = "/srv/files";

    protected void command(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String host = request.getParameter("host");
        Runtime r = Runtime.getRuntime();
        // ruleid: governedcode.java.command-injection
        r.exec("ping -c 1 " + host);
        String[] env = {"TARGET=" + host};
        // ruleid: governedcode.java.command-injection
        r.exec(new String[] {"/usr/bin/ping"}, env);
        List<String> args = new ArrayList<String>();
        args.add("sh");
        args.add("-c");
        args.add("nslookup " + host);
        ProcessBuilder pb = new ProcessBuilder();
        // ruleid: governedcode.java.command-injection
        pb.command(args);
        // ok: governedcode.java.command-injection
        r.exec(new String[] {"/usr/bin/uptime"});
        int count = Integer.parseInt(request.getParameter("count"));
        // ok: governedcode.java.command-injection
        r.exec("ping -c " + count + " example.org");
    }

    protected void files(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String name = request.getHeader("X-File");
        // ruleid: governedcode.java.path-traversal
        File f = new File(BASE, name);
        // ruleid: governedcode.java.path-traversal
        FileInputStream in = new FileInputStream(BASE + "/" + name);
        // ruleid: governedcode.java.path-traversal
        Path p = Paths.get(BASE, name);
        // ok: governedcode.java.path-traversal
        File g = new File(BASE, FilenameUtils.getName(name));
        // ok: governedcode.java.path-traversal
        File h = new File(BASE, "static.txt");
        in.close();
    }

    protected void ldap(HttpServletRequest request, DirContext ctx) throws Exception {
        String uid = request.getParameter("uid");
        SearchControls sc = new SearchControls();
        // ruleid: governedcode.java.ldap-injection
        ctx.search("ou=users,dc=example,dc=org", "(uid=" + uid + ")", sc);
        // ok: governedcode.java.ldap-injection
        ctx.search("ou=users,dc=example,dc=org", "(uid={0})", new Object[] {uid}, sc);
    }

    protected void xpath(HttpServletRequest request, org.w3c.dom.Document doc) throws Exception {
        String id = request.getParameter("id");
        XPath xp = XPathFactory.newInstance().newXPath();
        // ruleid: governedcode.java.xpath-injection
        xp.evaluate("/Employees/Employee[@emplid='" + id + "']", doc);
        // ruleid: governedcode.java.xpath-injection
        xp.compile("/Employees/Employee[@emplid='" + id + "']");
        // ok: governedcode.java.xpath-injection
        xp.evaluate("/Employees/Employee[@emplid='1']", doc);
    }

    protected void xss(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String q = request.getParameter("q");
        // ruleid: governedcode.java.reflected-xss
        response.getWriter().println("<p>Results for " + q + "</p>");
        // ruleid: governedcode.java.reflected-xss
        response.getWriter().printf("Results for %s", q);
        PrintWriter out = response.getWriter();
        // ruleid: governedcode.java.reflected-xss
        out.write(q);
        // ok: governedcode.java.reflected-xss
        response.getWriter().println("<p>Results for " + Encode.forHtml(q) + "</p>");
        // ok: governedcode.java.reflected-xss
        out.write(HtmlUtils.htmlEscape(q));
        // ok: governedcode.java.reflected-xss
        out.println("static text");
    }

    protected void json(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setContentType("application/json");
        String q = request.getParameter("q");
        // ok: governedcode.java.reflected-xss
        response.getWriter().write("{\"q\": \"" + q.replace("\"", "") + "\"}");
    }

    protected void html(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setContentType("text/html;charset=UTF-8");
        String q = request.getParameter("q");
        // ruleid: governedcode.java.reflected-xss
        response.getWriter().write(q);
    }

    protected void session(HttpServletRequest request) {
        String user = request.getParameter("user");
        HttpSession s = request.getSession();
        // ruleid: governedcode.java.trust-boundary-violation
        s.setAttribute("user", user);
        // ruleid: governedcode.java.trust-boundary-violation
        request.getSession().setAttribute(user, "1");
        // ok: governedcode.java.trust-boundary-violation
        s.setAttribute("visits", "1");
    }

    protected void ssrf(HttpServletRequest request) throws IOException {
        String target = request.getParameter("url");
        // ruleid: governedcode.java.ssrf
        new URL(target).openConnection();
        // ok: governedcode.java.ssrf
        new URL("https://api.example.org/status").openConnection();
    }

    protected void deserialize(HttpServletRequest request) throws Exception {
        // ruleid: governedcode.java.unsafe-deserialization
        ObjectInputStream ois = new ObjectInputStream(request.getInputStream());
        // ok: governedcode.java.unsafe-deserialization
        ObjectInputStream local = new ObjectInputStream(new FileInputStream("/var/cache/app.bin"));
        ois.close();
        local.close();
    }

    protected void cookies(HttpServletResponse response) {
        Cookie c = new Cookie("theme", "dark");
        // ruleid: governedcode.java.cookie-without-secure
        c.setSecure(false);
        Cookie d = new Cookie("sid", "x");
        // ok: governedcode.java.cookie-without-secure
        d.setSecure(true);
        response.addCookie(c);
        response.addCookie(d);
    }

    protected void helper(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String raw = request.getParameter("q");
        String passed = firstWord(raw);
        // ruleid: governedcode.java.reflected-xss
        response.getWriter().println(passed);
        String fixed = constant(raw);
        // ok: governedcode.java.reflected-xss
        response.getWriter().println(fixed);
    }

    private static String firstWord(String value) {
        return value.split(" ")[0];
    }

    private static String constant(String value) {
        return "fixed";
    }
}
