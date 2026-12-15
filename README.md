# PreFlight IaC

**¿Aprobarías un cambio que pide lectura pública para los archivos de tus clientes?**

PreFlight IaC ayuda a los equipos de desarrollo a revisar permisos, riesgos y costos mientras la infraestructura todavía es código. Analiza Terraform, AWS SAM y CloudFormation, señala dónde corregir y vuelve a evaluar la propuesta antes de que el equipo decida aplicarla.

**[Abrir la demo en AWS sin cuenta](https://d29n5irdmquti7.cloudfront.net/)** · [Probar en local](#demo-local) · [Arquitectura en AWS](#arquitectura-en-aws) · [Resultados](#resultados)

Hackatón AWS desde cero · Reto 5 · Productividad laboral · Blaymiro López

## Prueba la decisión del viernes

1. Abre la demo, elige **Terraform vulnerable** y pulsa **Ejecutar auditoría**.
2. En **Resumen**, abre **SEC-004** y pulsa **Ir a línea 7**. La instrucción [`acl = "public-read"`](samples/01-vulnerable-vpc.tf#L7) solicita lectura pública. Para determinar el acceso efectivo también hay que verificar los bloqueos de S3.
3. Decide qué cambio pedirías. En el minuto **4:15** del video de la entrega puedes comparar tu decisión con la del autor.

![Demo sin cuenta. El hallazgo SEC-004 de S3 lleva a la línea 7 del editor de Terraform.](docs/demo-ui.png)

La demo pública está programada hasta el **21 de diciembre de 2026 a las 23:59 de Guatemala (UTC−6)**. Cada red puede iniciar hasta seis auditorías por minuto. El cupo compartido es de 100 en 24 horas, con una auditoría a la vez. Si recibes `429`, espera un minuto. Si el cupo se agotó o la ventana terminó, los tres ejemplos siguen disponibles en [modo local](#demo-local).

## Cómo se relacionan el video y la demo

La demo pública y el recorrido local del video usan las mismas 12 reglas. El video también muestra la versión privada en AWS y una evaluación anterior con IA. La demostración completa de 4:35 acompaña la entrega del hackatón.

| Momento del video | Qué muestra | Cómo comprobarlo |
| --- | --- | --- |
| 00:40 | Arquitectura privada en Amplify con Cognito e historial por usuario. | Consulta el [diagrama y el flujo de AWS](#arquitectura-en-aws). |
| 01:20 | Auditoría local de Terraform. | Repite la revisión de la línea 7 en la demo pública. |
| 02:00 | Costo estimado de SAM y comparación del código. | Abre **SAM de alto costo** y compara la propuesta. |
| 02:40 | Ejecución privada anterior de Nova Lite en Amazon Bedrock. | Consulta los [resultados documentados](#resultados). La demo pública usa solo reglas. |
| 03:15 | Privacidad, informe y mapa de recursos. | Descarga el informe y revisa **Arquitectura**. En la demo, el historial se borra al recargar. |
| 03:45 | Auditoría de la propia plantilla de PreFlight. | Comprueba los días de retención con **Auditar PreFlight**. |

## Casos de uso

Para probar otro ejemplo, selecciónalo y pulsa **Ejecutar auditoría**. Si usas un archivo propio (`.tf`, `.yaml`, `.yml` o `.json`), **usa datos ficticios**. Al ejecutar la auditoría pública se envía el código a AWS. El nombre del archivo permanece en tu pestaña.

| Ejemplo | Acción | Resultado reproducible en la demo pública y en local |
| --- | --- | --- |
| [Terraform vulnerable](samples/01-vulnerable-vpc.tf) | Abre el hallazgo de S3. | Se activan **9 de 12 controles**. El permiso de lectura pública está en la línea 7. |
| [SAM de alto costo](samples/02-expensive-sam.yaml) | Abre **Código** y selecciona **Primer cambio**. | La propuesta cambia la tabla a pago por solicitud y ajusta permisos, retención y arquitectura. Los controles activos pasan de **4 a 0**. |
| [Auditar PreFlight](template.yaml) | En **Resumen → Evidencias**, elige **Retención** y busca `RetentionInDays`. | Ninguna regla se activa. Puedes comprobar que **5 grupos de logs** declaran siete días de retención. |

![Comparación de la plantilla SAM con la propuesta y su segundo análisis.](docs/demo-diff.png)

Puedes compartir un **informe Markdown** o un **inventario visual en SVG**. PreFlight mantiene el original en el editor y muestra los cambios por separado. El equipo decide qué cambios aplicar después de comprobar los permisos y el tráfico esperado.

## Arquitectura en AWS

### Demo pública en CloudFront

CloudFront sirve la interfaz desde un bucket privado de S3. Al pulsar **Ejecutar auditoría**, CloudFront firma la solicitud a Lambda. La función de admisión comprueba el origen y reserva un turno en DynamoDB. Una segunda función analiza el código sin salida a Internet. El informe vuelve al navegador y el motor carece de acceso al historial privado y a Bedrock.

[Perímetro público](guest_aws/perimeter/public.js) · [Admisión](guest_aws/perimeter/entry.py) · [Cuotas](guest_aws/perimeter/quota.py) · [Motor aislado](guest_aws/worker/engine.py) · [Despliegue temporal](tests/public_demo.py)

### Aplicación privada en Amplify

Este es el recorrido autenticado del video. El jurado puede evaluar los ejemplos desde CloudFront sin solicitar credenciales ni acceder a los datos de otras personas.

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

El 14 de diciembre de 2026 se comprobó el recorrido público sin iniciar sesión en Chrome. Los ejemplos devolvieron **9, 4 y 0 hallazgos**, respectivamente. Dos archivos de prueba con distintos permisos de lectura devolvieron 2 y 1. También se comprobaron la descarga del informe y el aislamiento del historial entre pestañas.

### Evaluaciones privadas con Nova Lite

El 13 de diciembre de 2026 se ejecutó una auditoría por ejemplo con Nova Lite en un entorno privado temporal de AWS. Los tiempos se midieron desde el navegador.

| Plantilla | Controles activados | Puntaje y riesgo | Tiempo |
| --- | ---: | --- | ---: |
| Terraform vulnerable | 9 | 34/100 · Crítico | 7,278 s |
| SAM de alto costo | 4 | 34/100 · Crítico | 3,008 s |
| PreFlight IaC | 0 | 75/100 · Medio | 3,036 s |

**Cero controles activados no garantiza una plantilla segura.** Nova asignó 75/100 a la propia infraestructura de PreFlight, por debajo de los [umbrales internos](tests/browser/nova.mjs) de 80 para la API y 85 para la interfaz. La integración con el modelo permanece desactivada. Los resultados de la tabla corresponden a pruebas anteriores y no se reproducen al pulsar el botón de la demo pública.

El gráfico reconstruye el flujo interno de otra ejecución de Terraform del 12 de diciembre a partir de [eventos de CloudWatch](docs/step-functions-events.json).

![Ejecución de Step Functions Express con tres tareas completadas en 8,895 segundos.](docs/step-functions-flow.png)

## Costos

- **Infraestructura analizada.** Con las [tarifas de referencia](backend/aws_rates.csv), el ejemplo Terraform suma USD 552,61 al mes en partidas cubiertas y el de SAM, USD 28,48. El informe desglosa recursos, cantidades, SKU y precios. Son subtotales de lista antes de créditos, impuestos y conceptos no cubiertos.
- **Uso del modelo.** Las tres evaluaciones de la tabla consumieron 9.596 tokens de entrada y 1.047 de salida. Solo la inferencia se estimó en USD 0,00082704 antes de créditos.
- **Operación de la demo.** El [estimador del perímetro](tests/perimeter_cost.py) distingue visitas, rechazos y auditorías. Supone precios de EE. UU. y cómputo en `us-east-1`. Excluye almacenamiento, alarmas, operaciones de administración e impuestos. Una alerta de presupuesto no limita el gasto.

## Seguridad y privacidad

- **Mínimo privilegio.** Cada función tiene un rol IAM propio. El historial privado se separa por identidad. Los enlaces firmados a informes duran como máximo una hora.
- **Datos de entrada.** El navegador enmascara patrones conocidos. La detección es parcial. Usa datos ficticios, revisa los informes antes de compartirlos y **no despliegues las plantillas de ejemplo**.
- **Aislamiento.** La URL de Lambda requiere firma IAM y el bucket de la web bloquea accesos públicos directos. El historial privado requiere una identidad individual. La demo de invitados conserva en DynamoDB marcas de tiempo y seudónimos temporales para aplicar los límites de uso.
- **Límites comprobados.** La séptima solicitud desde la misma red en un minuto recibió `429`. Otra red pudo realizar una auditoría. Las alarmas de tráfico pueden interrumpir el servicio antes del vencimiento. Si preparas una prueba con código confidencial, usa la instalación local.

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

Pasaron **204 pruebas** del proyecto, 171 en Python y 33 en el frontend. La validación también cubrió la compilación de SAM, los recorridos en Chrome, la accesibilidad, la detección de secretos y la revisión de dependencias.

Para repetir las pruebas unitarias en Windows, abre otra terminal PowerShell en la raíz del repositorio tras instalar las dependencias.

```powershell
.\.venv\Scripts\python.exe -I -B -X utf8 tests/unit_local.py
Push-Location frontend
corepack.cmd pnpm test
Pop-Location
```

[Pruebas de la demo pública](tests/test_public_demo.py) · [Pruebas de seguridad](tests/test_trust_boundaries.py) · [Pruebas del navegador](tests/browser/) · [Validador integral](tests/validate_local.py)

## Autoría y metodología

**Blaymiro López** · Reto 5 · Productividad laboral

El desarrollo siguió **Feature-Driven Development (FDD)**. Cada entrega se organizó alrededor de una tarea del usuario, desde cargar una plantilla hasta comprobar una corrección y compartir el informe. La [interfaz por funcionalidades](frontend/src/features/) y las [pruebas](tests/) permiten seguir cada recorrido hasta su implementación.
