import type { AuditRequest } from "../types/audit";
declare const __SAMPLES__: string[];
export const examples: (AuditRequest & { name: string; hint: string })[] = [
  {
    name: "Terraform vulnerable",
    hint: "S3 público, IAM y red abierta",
    filename: "01-vulnerable-vpc.tf",
    iac_type: "terraform",
    code: __SAMPLES__[0],
  },
  {
    name: "SAM de alto costo",
    hint: "Capacidad fija y permisos amplios",
    filename: "02-expensive-sam.yaml",
    iac_type: "sam",
    code: __SAMPLES__[1],
  },
  {
    name: "Auditar PreFlight",
    hint: "Infraestructura de esta aplicación",
    filename: "template.yaml",
    iac_type: "sam",
    code: __SAMPLES__[2],
  },
];
