# PreFlight IaC

**¿Aprobarías un cambio que pide lectura pública para los archivos de tus clientes?**

En la [línea 7 del ejemplo de Terraform](samples/01-vulnerable-vpc.tf#L7), `acl = "public-read"` solicita ese permiso. PreFlight señala la línea, explica el riesgo y estima cuánto costarían los recursos antes de desplegarlos. El equipo puede comparar una corrección y volver a analizarla sin salir del editor.

**Hackatón AWS · Reto 5 · Productividad laboral**

[Probar en local](#demo-local) · [Casos de uso](#casos-de-uso) · [Arquitectura](#arquitectura-en-aws) · [Resultados](#resultados) · [Seguridad](#seguridad-y-privacidad)

![Auditoría local de Terraform. El editor señala la línea 7 y el resumen muestra nueve controles activados y riesgo crítico.](docs/demo-ui.png)

## Demostración

La [aplicación local](#demo-local) permite probar los tres ejemplos y revisar archivos propios **sin cuenta de AWS ni llamadas a Nova**. El entorno de AWS con historial por usuario requiere autenticación.

| Momento del video | Qué se demuestra |
| --- | --- |
| 00:00 | La decisión de aprobar un cambio y el recorrido de la solicitud en AWS. |
| 01:20 | Cómo pasar del hallazgo en Terraform a la línea de código. |
| 02:00 | Cuánto cuesta la capacidad fija de DynamoDB y cómo revisar una alternativa. |
| 02:40 | Una evaluación anterior de Nova Lite y el segundo análisis de la propuesta. |
| 03:15 | El informe privado, el mapa de recursos y la auditoría de PreFlight. |

## Casos de uso

Selecciona un ejemplo y pulsa **Ejecutar auditoría**. También puedes cargar un archivo `.tf`, `.yaml`, `.yml` o `.json` sin datos sensibles. El analizador admite Terraform, AWS SAM y CloudFormation.

| Ejemplo | Acción | Resultado reproducible con reglas locales |
| --- | --- | --- |
| [Terraform vulnerable](samples/01-vulnerable-vpc.tf) | Abre el hallazgo de S3 y pulsa **Ir a línea**. | Se activan **9 de 12 controles**. La solicitud de lectura pública exige revisar también los bloqueos de acceso del servicio. |
| [SAM de alto costo](samples/02-expensive-sam.yaml) | Abre **Código** y selecciona **Primer cambio**. | La propuesta cambia la tabla a pago por solicitud, ajusta permisos, retención y arquitectura. Los controles activos pasan de **4 a 0**. |
| [Auditar PreFlight](template.yaml) | En **Resumen → Evidencias**, elige **Retención** y busca `RetentionInDays`. | Ninguna regla se activa. Aun así, puedes comprobar que **5 grupos de logs** declaran siete días de retención. |

![Comparación del ejemplo SAM. La plantilla original permanece a la izquierda y la propuesta local muestra los cambios y el segundo escaneo a la derecha.](docs/demo-diff.png)

La revisión se puede compartir como **informe Markdown** o **inventario visual en SVG**. El código original permanece en el editor. El equipo decide qué cambios aplicar después de comprobar los permisos y el tráfico esperado.

## Arquitectura en AWS

![Arquitectura privada de PreFlight con Amplify, Cognito, API Gateway, Lambda, Step Functions, Bedrock, DynamoDB y S3.](docs/architecture-aws.png)

[Ampliar el diagrama](docs/architecture-aws.svg) · [Infraestructura SAM](template.yaml) · [Flujo de Step Functions](statemachine/audit_workflow.asl.json)

1. **Amplify** sirve la aplicación React. **Cognito** identifica al usuario y **API Gateway** valida el acceso.
2. Una función **Lambda** valida la entrada y enmascara patrones sensibles. **Step Functions Express** coordina el escaneo, la evaluación y el informe. Una plantilla inválida devuelve `422` antes de llamar al modelo.
3. El [escáner](backend/scanner/rules.py) aplica 12 controles. El [asesor](backend/advisor/) combina tarifas de referencia con una evaluación opcional de **Amazon Nova Lite** en Bedrock.
4. **DynamoDB** conserva los resúmenes por identidad y **S3** almacena informes cifrados. **CloudWatch** registra el progreso del flujo sin incluir las plantillas en los eventos de ejecución.

El diagrama corresponde al ensayo original. El [flujo actual](statemachine/audit_workflow.asl.json#L39) dispone de 24 segundos y el [cliente](backend/timing.py#L6) espera hasta 26 segundos.

## Reglas e inteligencia artificial

Las reglas localizan hallazgos verificables. Nova puede evaluar cinco pilares de AWS Well-Architected, explicar riesgos y proponer cambios. El modelo está desactivado por defecto. Si una evaluación falla, la aplicación conserva los resultados por reglas.

PreFlight [valida la respuesta](backend/advisor/response.py) y vuelve a escanear el código propuesto. Para mostrar una corrección exige conservar tipos y nombres lógicos de recursos, resolver al menos un control y no activar otros nuevos. En el caso de Terraform, la propuesta de Nova resolvió un hallazgo relacionado con la contraseña de RDS y **dejó ocho por revisar**.

## Resultados

El 13 de diciembre de 2026 se ejecutó una auditoría por ejemplo con Nova Lite en un entorno privado temporal de AWS. Los tiempos se midieron desde el navegador.

| Plantilla | Controles activados | Puntaje y riesgo | Tiempo |
| --- | ---: | --- | ---: |
| Terraform vulnerable | 9 | 34/100 · Crítico | 7,278 s |
| SAM de alto costo | 4 | 34/100 · Crítico | 3,008 s |
| PreFlight IaC | 0 | 75/100 · Medio | 3,036 s |

Las tres ejecuciones tardaron menos de 12 segundos. **Cero controles activados no garantiza una plantilla segura.** La autoauditoría obtuvo 75/100 con Nova, por debajo de los [umbrales de aceptación](tests/browser/nova.mjs) de 80 para la API y 85 para la interfaz. La aprobación del modelo para producción sigue pendiente.

El siguiente gráfico reconstruye **otra ejecución de Terraform**, del 12 de diciembre, a partir de [eventos de CloudWatch](docs/step-functions-events.json). Mide solo el flujo interno.

![Ejecución de Step Functions Express con tres tareas completadas en 8,895 segundos.](docs/step-functions-flow.png)

## Costos

- **Infraestructura analizada.** Con las [tarifas de referencia](backend/aws_rates.csv), el ejemplo Terraform suma USD 552,61 al mes en partidas cubiertas y el de SAM, USD 28,48. El informe desglosa recursos, cantidades, SKU y precios. Son subtotales de lista antes de créditos, impuestos y conceptos no cubiertos.
- **Uso del modelo.** Las tres evaluaciones de la tabla consumieron 9.596 tokens de entrada y 1.047 de salida. Solo la inferencia se estimó en USD 0,00082704 antes de créditos.
- **Operación de la demo.** El [estimador del perímetro](tests/perimeter_cost.py) distingue visitas, rechazos y auditorías. Supone precios de EE. UU. y cómputo en `us-east-1`. Excluye almacenamiento, alarmas, operaciones de administración e impuestos. Una alerta de presupuesto no limita el gasto.

## Seguridad y privacidad

- **Mínimo privilegio.** Cada función tiene un rol IAM propio. El historial privado se separa por identidad. Los enlaces firmados a informes duran como máximo una hora.
- **Datos de entrada.** El navegador enmascara patrones conocidos. La detección es parcial. Usa datos ficticios, revisa los informes antes de compartirlos y **no despliegues las plantillas de ejemplo**.
- **Aislamiento.** En el [ensayo de invitados](guest_aws/perimeter/), CloudFront firmó el acceso a Lambda. El motor trabajó sin salida a Internet, sin Nova y sin acceso al historial privado.
- **Límites comprobados.** Un origen completó seis auditorías en un minuto y recibió `429` en la séptima. Un segundo origen pudo auditar. La alarma de tráfico deshabilitó la distribución y se retiraron los 33 recursos temporales. El acceso anónimo sigue cerrado.

## Demo local

Requisitos probados en Windows con Python 3.13, Node.js 22, Corepack y pnpm 10.34.10. La instalación inicial descarga dependencias. Ejecuta los comandos desde una carpeta donde quieras clonar el repositorio.

### Windows · PowerShell

```powershell
git clone https://github.com/blaylopez/preflight-iac.git
Set-Location preflight-iac
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt -r tests/requirements.txt
Set-Location frontend
corepack.cmd pnpm install --frozen-lockfile --ignore-scripts
$env:PREFLIGHT_ISOLATED = "1"
corepack.cmd pnpm dev
```

<details>
<summary>Linux y macOS · Bash</summary>

```bash
git clone https://github.com/blaylopez/preflight-iac.git
cd preflight-iac
python3.13 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements.txt -r tests/requirements.txt
cd frontend
corepack pnpm install --frozen-lockfile --ignore-scripts
PREFLIGHT_ISOLATED=1 corepack pnpm dev
```

</details>

Abre [127.0.0.1:5173](http://127.0.0.1:5173/) y comprueba que aparece **Modo local**. Pulsa `Ctrl+Enter` o `⌘+Enter` para auditar y `F8` para recorrer los hallazgos. El historial se pierde al recargar. Detén el servidor con `Ctrl+C`.

## Pruebas

Pasaron **199 pruebas** del proyecto, 166 en Python y 33 en el frontend. La validación también cubrió la compilación de SAM, los recorridos en Chrome, la accesibilidad, la detección de secretos y la revisión de dependencias.

Para repetir las pruebas unitarias en Windows, abre otra terminal PowerShell en la raíz del repositorio tras instalar las dependencias.

```powershell
.\.venv\Scripts\python.exe -I -B -X utf8 tests/unit_local.py
Push-Location frontend
corepack.cmd pnpm test
Pop-Location
```

[Pruebas de seguridad](tests/test_trust_boundaries.py) · [Pruebas del navegador](tests/browser/) · [Validador integral](tests/validate_local.py)

## Autoría y metodología

**Blaymiro López** · Reto 5 · Productividad laboral

El desarrollo siguió **Feature-Driven Development (FDD)**. Cada entrega se organizó alrededor de una tarea del usuario, desde cargar una plantilla hasta comprobar una corrección y compartir el informe. La [interfaz por funcionalidades](frontend/src/features/) y las [pruebas](tests/) permiten seguir cada recorrido hasta su implementación.
