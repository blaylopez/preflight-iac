export type Kind = "terraform" | "sam" | "cloudformation";
export type Risk = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export type AuditRequest = { filename: string; iac_type: Kind; code: string };
export type Finding = {
  rule_id: string;
  severity: Risk;
  pillar: string;
  title: string;
  evidence: string;
  line_number?: number;
  recommendation: string;
};
export const pillars = {
  security: "Seguridad",
  cost_optimization: "Optimización de costos",
  reliability: "Confiabilidad",
  operational_excellence: "Excelencia operativa",
  performance_efficiency: "Eficiencia del rendimiento",
};
export type SourceEntry = {
  id: string;
  line: number;
  resource: string;
  detail: string;
  cited: boolean;
};
export type PriceReference = {
  region: string;
  escenario: string;
  publicaciones: string[];
  subtotal_usd: string;
  alcance: string;
  supuestos: string[];
  partidas: {
    sku: string;
    servicio: string;
    concepto: string;
    unidad: string;
    cantidad: string;
    tarifa_usd: string;
    usd: string;
  }[];
};
export type AuditDetails = {
  analysis: "static" | "nova";
  controls: Record<string, string>;
  sources: SourceEntry[];
  truncated: boolean;
  unknown_citations: boolean;
  prices: PriceReference | null;
  proposal: { origin: "rules" | "nova"; remaining: string[] } | null;
};
export type Result = Omit<AuditRequest, "code"> & {
  audit_id: string;
  timestamp: string;
  overall_score: number;
  risk_level: Risk;
  pillar_scores: Record<keyof typeof pillars, number>;
  estimated_monthly_cost_usd: {
    current: number;
    optimized: number;
    potential_savings: number;
  };
  static_findings: Finding[];
  ai_summary: string;
  remediated_code: string;
  mermaid_diagram: string;
  report_download_url: string;
  local_report?: string;
  audit_details?: AuditDetails;
};
export const riskLabels = {
  CRITICAL: "Crítico",
  HIGH: "Alto",
  MEDIUM: "Medio",
  LOW: "Bajo",
};
export const languages = {
  terraform: "Terraform",
  sam: "AWS SAM",
  cloudformation: "CloudFormation",
};
