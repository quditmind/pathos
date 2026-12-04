// Test fixture for workers/rules/governedcode-sast-java.yml (Spring MVC). Not compiled.
package fixture;

import java.io.File;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SpringFixture {
    @GetMapping("/files/{name}")
    public String file(@PathVariable String name) throws Exception {
        // ruleid: governedcode.java.path-traversal
        File f = new File("/srv/files", name);
        return f.getName();
    }

    @GetMapping("/run")
    public String run(@RequestParam("cmd") String cmd) throws Exception {
        // ruleid: governedcode.java.command-injection
        Runtime.getRuntime().exec(cmd);
        return "ok";
    }

    @GetMapping("/static")
    public String fixed(@RequestParam("x") String x) throws Exception {
        // ok: governedcode.java.command-injection
        Runtime.getRuntime().exec("uptime");
        return "ok";
    }
}
