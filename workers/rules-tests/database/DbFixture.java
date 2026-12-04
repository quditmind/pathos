// Test fixture for workers/rules/governedcode-database.yml (Java). Not compiled.
package fixture;

import com.mongodb.BasicDBObject;
import com.mongodb.client.model.Filters;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import javax.persistence.EntityManager;
import javax.servlet.http.HttpServletRequest;
import org.springframework.jdbc.core.JdbcTemplate;

public class DbFixture {
    // ruleid: governedcode.database.connection-string-hardcoded-password
    static final String URL = "jdbc:mysql://app:fixture-jdbc-pass-not-real@db.internal:3306/app";
    // ruleid: governedcode.database.connection-string-tls-disabled
    static final String URL2 = "jdbc:mysql://db.internal:3306/app?useSSL=false";
    // ok: governedcode.database.connection-string-tls-disabled
    static final String URL3 = "jdbc:postgresql://db.internal:5432/app?sslmode=verify-full";

    ResultSet jdbc(Connection conn, String name) throws Exception {
        Statement st = conn.createStatement();
        // ruleid: governedcode.database.java.jdbc-string-building
        ResultSet rs = st.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
        // ruleid: governedcode.database.java.jdbc-string-building
        PreparedStatement ps = conn.prepareStatement("DELETE FROM users WHERE name = '" + name + "'");
        String sql = "UPDATE users SET name = '" + name + "'";
        // ruleid: governedcode.database.java.jdbc-string-building
        st.executeUpdate(sql);
        // ok: governedcode.database.java.jdbc-string-building
        PreparedStatement ok = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
        ok.setString(1, name);
        // ok: governedcode.database.java.jdbc-string-building
        System.out.println("select " + name);
        return rs;
    }

    void jpa(EntityManager em, JdbcTemplate jt, String id) {
        // ruleid: governedcode.database.java.jdbc-string-building
        em.createNativeQuery("SELECT * FROM orders WHERE id = " + id).getResultList();
        // ruleid: governedcode.database.java.jdbc-string-building
        jt.queryForList(String.format("SELECT * FROM orders WHERE id = '%s'", id));
        // ok: governedcode.database.java.jdbc-string-building
        jt.queryForList("SELECT * FROM orders WHERE id = ?", id);
    }

    void servlet(HttpServletRequest request, Connection conn) throws Exception {
        String id = request.getParameter("id");
        String sql = "{call order_details(" + id + ")}";
        // ruleid: governedcode.database.java.jdbc-string-building
        conn.prepareCall(sql);
        String status = "open";
        String fixed = "SELECT * FROM orders WHERE status = '" + status + "'";
        // ok: governedcode.database.java.jdbc-string-building
        conn.createStatement().executeQuery(fixed);
        int n = Integer.parseInt(request.getParameter("n"));
        // ok: governedcode.database.java.jdbc-string-building
        conn.createStatement().executeQuery("SELECT * FROM orders LIMIT " + n);
        String bar = lookup(id);
        // ruleid: governedcode.database.java.jdbc-string-building
        conn.createStatement().execute("DELETE FROM orders WHERE id = " + bar);
    }

    private static String lookup(String value) {
        return value.trim();
    }

    void mongo(String expr) {
        // ruleid: governedcode.database.java.nosql-injection
        Object a = Filters.where("this.owner == '" + expr + "'");
        // ruleid: governedcode.database.java.nosql-injection
        Object b = new BasicDBObject("$where", expr);
        // ok: governedcode.database.java.nosql-injection
        Object c = Filters.where("this.active == true");
    }
}
