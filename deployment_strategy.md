# Deployment Strategy – Project Guardian 2.0

## 📌 Goal
Deploy a **PII Detector & Redactor** that scans data streams, identifies sensitive fields, and masks them **without introducing significant latency**, ensuring no PII leaks into logs, APIs, or internal dashboards.

---

## 🔹 Where to Deploy
The solution must live **close to the data ingress point** to catch PII before it propagates into internal systems.

### Options Considered
- **DaemonSet**: Runs on every Kubernetes node. Good for system-wide monitoring, but adds overhead.  
- **Sidecar Container**: Lightweight, deployable alongside each microservice pod. Ensures redaction at the application layer.  
- **API Gateway Plugin (Nginx/Kong/Envoy)**: Intercepts requests/responses at the edge before hitting services.  
- **Internal App Middleware**: Integrated directly into codebases, but higher dev cost and harder to scale.  

---

## ✅ Final Choice: **API Gateway Plugin + Sidecar Hybrid**
- **API Gateway Plugin (Primary)**  
  - Redacts PII in all inbound/outbound traffic.  
  - Low-latency regex + NER scanning.  
  - Scales horizontally with load balancers.  
  - Centralized → easier to manage rules.  

- **Sidecar Container (Secondary)**  
  - Attached to services that generate logs.  
  - Ensures PII is masked before log persistence.  

---

## 🔹 Architecture
