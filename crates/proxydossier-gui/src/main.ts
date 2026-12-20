import "./app.css";
import { start } from "./app";
import { applyTheme } from "./lib/theme";

applyTheme();
const el = document.getElementById("app");
if (el) void start(el);
