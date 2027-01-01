import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { renderPage } from "./build.mjs";

const dist = new URL("dist/", import.meta.url);
const target = new URL("check.html", dist);

const runner = `<script type="module">
  ${readFileSync(new URL("smoke.js", import.meta.url), "utf8")}
  const output = document.createElement("pre");
  output.setAttribute("role", "status");
  document.body.prepend(output);
  output.textContent = "Running browser checks…";
  try {
    const checks = await runChecks();
    output.textContent = "Passed " + checks.length + " checks at " + innerWidth + "px.\\n" + checks.join("\\n");
    document.title = "PASS · Selection Diff";
  } catch (error) {
    output.textContent = "Browser check failed. " + error.message;
    document.title = "FAIL · Selection Diff";
    throw error;
  }
</script>`;
mkdirSync(dist, { recursive: true });
writeFileSync(
  target,
  renderPage().replace("</html>", () => runner + "\n</html>"),
);
console.log(fileURLToPath(target));
