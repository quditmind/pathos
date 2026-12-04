const express = require("express");
const session = require("express-session");
const cors = require("cors");

// ruleid: governedcode.misconfig.express.helmet-missing, governedcode.misconfig.express.x-powered-by
const app = express();

// ruleid: governedcode.misconfig.express.cors-any-origin
app.use(cors());
// ruleid: governedcode.misconfig.express.cors-any-origin
app.use(cors({ origin: "*" }));
// ruleid: governedcode.misconfig.express.cors-any-origin
app.use(cors({ origin: true, credentials: true }));
// ok: governedcode.misconfig.express.cors-any-origin
app.use(cors({ origin: ["https://app.example.com"], credentials: true }));

// ruleid: governedcode.misconfig.express.trust-proxy-all
app.set("trust proxy", true);
// ok: governedcode.misconfig.express.trust-proxy-all
app.set("trust proxy", 1);

// ruleid: governedcode.misconfig.express.insecure-cookie
app.use(session({ secret: process.env.SESSION_SECRET, cookie: { secure: false } }));

app.get("/login", (req, res) => {
  // ruleid: governedcode.misconfig.express.insecure-cookie
  res.cookie("sid", "value", { httpOnly: false, secure: true });
  // ok: governedcode.misconfig.express.insecure-cookie
  res.cookie("pref", "dark", { httpOnly: true, secure: true, sameSite: "lax" });
  // ruleid: governedcode.misconfig.express.cors-any-origin
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.send("ok");
});

app.listen(3000);
