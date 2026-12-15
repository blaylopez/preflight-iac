import { createRoot } from "react-dom/client";
import "@fontsource/jetbrains-mono/latin-400.css";
import "./index.css";
import { WebAccess } from "./WebAccess";
import App from "./App";

declare const __MODE__: string;
createRoot(document.getElementById("root")!).render(
  __MODE__ === "hosted" ? <WebAccess /> : <App />,
);
