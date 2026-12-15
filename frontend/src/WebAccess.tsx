import { useState, useEffect, type FormEvent } from "react";
import { LockKeyhole } from "lucide-react";
import App from "./App";
import { signIn, type WebConfig, type Session } from "./services/web";

declare const __WEB__: WebConfig | null;
export function WebAccess() {
  const [session, setSession] = useState<Session>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  useEffect(() => {
    if (!session) return;
    const timer = setTimeout(
      () => setSession(undefined),
      Math.max(0, session.expires - Date.now()),
    );
    return () => clearTimeout(timer);
  }, [session]);
  async function login(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!__WEB__ || busy) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    form.reset();
    setBusy(true);
    setError(false);
    try {
      setSession(
        await signIn(
          __WEB__,
          String(data.get("username")).trim(),
          String(data.get("password")),
        ),
      );
    } catch {
      setError(true);
    } finally {
      setBusy(false);
    }
  }
  if (session)
    return <App session={session} logout={() => setSession(undefined)} />;
  return (
    <main className="access">
      <section className="panel">
        <div className="brand">
          <img src="/plane.svg" width={33} height={33} alt="" />
          PreFlight <strong>IaC</strong>
        </div>
        <h1>Acceso privado</h1>
        {__WEB__ ? (
          <form onSubmit={login} method="post">
            <p>
              Usa tu cuenta de prueba de PreFlight. La sesión termina al
              recargar la página.
            </p>
            <label>
              Usuario
              <input
                name="username"
                autoComplete="username"
                required
                maxLength={128}
              />
            </label>
            <label>
              Contraseña
              <input
                name="password"
                type="password"
                autoComplete="current-password"
                required
                maxLength={256}
              />
            </label>
            {error && (
              <p role="alert">
                No se pudo iniciar sesión. Comprueba tu acceso con el
                administrador.
              </p>
            )}
            <button className="primary" disabled={busy}>
              <LockKeyhole size={16} />
              {busy ? "Verificando…" : "Entrar"}
            </button>
          </form>
        ) : (
          <p>
            Esta compilación no tiene una API configurada. Para trabajar
            localmente, inicia el servidor de desarrollo.
          </p>
        )}
      </section>
    </main>
  );
}
