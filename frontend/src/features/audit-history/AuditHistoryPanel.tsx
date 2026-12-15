import { useEffect, useState } from "react";
import { RefreshCw, Database, Clock3 } from "lucide-react";
import { history, type Entry } from "../../services/history";
import type { Session } from "../../services/web";
import { languages, riskLabels } from "../../types/audit";

const date = new Intl.DateTimeFormat("es-GT", {
  day: "numeric",
  month: "short",
  hour: "2-digit",
  minute: "2-digit",
});
export function useHistory(local: boolean, session?: Session) {
  const [items, setItems] = useState<Entry[]>([]);
  const [error, warn] = useState(false);
  const [loading, setLoading] = useState(!local);
  const [version, reload] = useState(0);
  function refresh(item?: Entry) {
    if (local) {
      if (item) setItems((old) => [item, ...old].slice(0, 15));
      return;
    }
    reload((n) => n + 1);
  }
  useEffect(() => {
    if (local) return;
    const controller = new AbortController();
    setLoading(true);
    warn(false);
    history(session, controller.signal)
      .then((data) => {
        if (!controller.signal.aborted) setItems(data);
      })
      .catch(() => {
        if (!controller.signal.aborted) warn(true);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [local, session, version]);
  return { items, loading, error, local, refresh };
}

export function AuditHistoryPanel({
  items,
  loading,
  error,
  local,
  refresh,
}: ReturnType<typeof useHistory>) {
  const Icon = local ? Clock3 : Database;
  return (
    <div className="history">
      <div className="row">
        <h2>
          <Icon size={16} />
          {local ? "Esta sesión" : "DynamoDB"}
        </h2>
        {!local && (
          <button
            className="download"
            disabled={loading}
            onClick={() => refresh()}
          >
            <RefreshCw size={14} className={loading ? "spin" : ""} />
            Actualizar
          </button>
        )}
      </div>
      <p className="caption">
        {local
          ? "Últimas 15 auditorías locales. Se borran al recargar la página."
          : "Tus últimas 15 auditorías de los últimos 7 días. Hora local."}
      </p>
      {error && (
        <p role="alert">
          No se pudo actualizar el historial. Inténtalo de nuevo.
        </p>
      )}
      {loading && <p role="status">Consultando historial…</p>}
      {!loading && !error && !items.length && (
        <p className="caption">Aún no has realizado auditorías.</p>
      )}
      <ol>
        {items.map((entry) => (
          <li key={entry.audit_id} className={entry.risk_level}>
            <div className="history-score">
              {entry.overall_score}
              <small>/100</small>
            </div>
            <div className="history-info">
              <strong title={entry.filename}>{entry.filename}</strong>
              <small>
                {languages[entry.iac_type]} ·{" "}
                <time dateTime={entry.timestamp}>
                  {date.format(new Date(entry.timestamp))}
                </time>
              </small>
              <small>
                <b>{riskLabels[entry.risk_level]}</b> · {entry.findings_count}{" "}
                {entry.findings_count === 1 ? "hallazgo" : "hallazgos"}
              </small>
              {entry.savings !== undefined && (
                <small>
                  Ahorro estimado{" "}
                  {entry.savings.toLocaleString("en-US", {
                    style: "currency",
                    currency: "USD",
                  })}
                  /mes
                </small>
              )}
            </div>
          </li>
        ))}
      </ol>
    </div>
  );
}
