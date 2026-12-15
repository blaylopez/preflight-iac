// Solo para QA. No importar en la aplicación ni enviar los objetivos al modelo.
export function novaChecks(data, elapsed, selfReview) {
  const details = data.audit_details;
  const pending = [];
  if (!Number.isFinite(elapsed) || elapsed <= 0 || elapsed >= 12000)
    pending.push("latencia");
  if (
    details?.analysis !== "nova" ||
    data.ai_summary.startsWith("Solo análisis")
  )
    pending.push("sin inferencia confirmada");
  if (selfReview) {
    const score = data.overall_score;
    if (!Number.isInteger(score) || score < 80 || score > 100)
      pending.push("umbral API de 80");
    if (!Number.isInteger(score) || score < 85 || score > 100)
      pending.push("umbral visual de 85");
    if (data.risk_level !== "LOW") pending.push("riesgo residual");
    if (
      details?.truncated !== false ||
      details?.unknown_citations !== false ||
      !Array.isArray(details.sources) ||
      !details.sources.length
    )
      pending.push("evidencia incompleta");
  }
  return pending;
}
