import express from "express";
import helmet from "helmet";

// ok: governedcode.misconfig.express.helmet-missing, governedcode.misconfig.express.x-powered-by
const app = express();
app.use(helmet());
app.disable("x-powered-by");

app.get("/", (_req, res) => {
  res.send("hello");
});

app.listen(8080);
