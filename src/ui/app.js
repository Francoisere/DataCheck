document.addEventListener("DOMContentLoaded", () => {
    const $ = (id) => document.getElementById(id);

    const form = $("scan-form");
    const urlInput = $("url-input");
    const btnScan = $("btn-scan");
    const btnIcon = $("btn-icon");
    const btnLabel = $("btn-label");
    const loading = $("loading");
    const loadingStep = $("loading-step");
    const progressFill = $("progress-fill");
    const errorBox = $("error");
    const errorMessage = $("error-message");
    const results = $("results");
    const urlError = $("url-error");

    const STEPS = [
        "Abriendo el sitio en un navegador sin interfaz...",
        "Registrando las peticiones que hace la página...",
        "Revisando cookies y almacenamiento local antes del consentimiento...",
        "Buscando la política de privacidad en el pie de página...",
        "Buscando canales para ejercer derechos ARCO...",
        "Preparando el informe...",
    ];

    const PILARES = [
        { key: "politica_privacidad", name: "Política de privacidad", icon: "i-file" },
        { key: "canales_arco", name: "Derechos ARCO", icon: "i-mail" },
        { key: "consentimiento_cookies", name: "Consentimiento y cookies", icon: "i-cookie" },
    ];

    const TONE_ICON = { ok: "i-check", warn: "i-alert", fail: "i-x", info: "i-info" };
    const FINDING_TONE = { OK: "ok", WARNING: "warn", FAIL: "fail" };

    let progressTimer = null;
    let scanning = false;
    let activeFlowRunId = 0;
    let findingSeq = 0;

    /* ---------- Utilidades ---------- */

    function esc(text) {
        const div = document.createElement("div");
        div.textContent = text == null ? "" : String(text);
        return div.innerHTML;
    }

    function icon(id, size = 20) {
        return `<svg class="icon" width="${size}" height="${size}" aria-hidden="true"><use href="#${id}"/></svg>`;
    }

    function toneOf(value) {
        const v = String(value || "").toLowerCase();
        if (v.includes("no_accesible") || v.includes("no accesible")) return "warn";
        // Primero los negativos: "no_cumple" también contiene "cumple"
        if (/(^|[^a-z])no[_\s-]?cumple/.test(v) || v.includes("rech") || v.includes("falla") || v.includes("fail")) return "fail";
        if (v.includes("aprob") || v.includes("cumple") || v === "ok") return "ok";
        return "warn";
    }

    /* ---------- Validación de la dirección ---------- */

    const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,61}$/;
    const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
    const FORMAT_MSG = "URL inaccesible o formato no válido. Escribe un dominio como ejemplo.cl, sin espacios.";

    function parseTarget(raw) {
        const text = (raw || "").trim();
        if (!text) return { error: "Escribe la dirección de un sitio web." };
        if (/\s/.test(text)) return { error: FORMAT_MSG };

        const proto = text.match(/^([a-z][a-z0-9+.-]*):\/\//i);
        if (proto && !/^https?$/i.test(proto[1])) {
            return { error: "URL inaccesible o formato no válido. Solo se aceptan direcciones http:// o https://." };
        }

        const withProto = proto ? text : "https://" + text;
        let host;
        try {
            host = new URL(withProto).hostname;
        } catch (e) {
            return { error: FORMAT_MSG };
        }
        // localhost y direcciones IP se aceptan para poder probar sitios locales
        if (!(DOMAIN_RE.test(host) || host === "localhost" || IPV4_RE.test(host))) {
            return { error: FORMAT_MSG };
        }
        return { url: withProto };
    }

    function showFieldError(message) {
        urlError.textContent = message;
        urlError.hidden = false;
        urlInput.setAttribute("aria-invalid", "true");
        urlInput.setAttribute("aria-describedby", "url-error");
        urlInput.focus();
    }

    function clearFieldError() {
        urlError.hidden = true;
        urlInput.removeAttribute("aria-invalid");
        urlInput.removeAttribute("aria-describedby");
    }

    /* ---------- Datos del sitio auditado ---------- */

    // Orden de búsqueda del ícono: 1) favicon.ico del propio sitio; 2) servicio de favicons de Google
    // (resuelve los sitios que declaran el ícono solo en el HTML o que no exponen /favicon.ico);
    // 3) ícono genérico. Para no consultar a Google, borra el segundo elemento de la lista.
    const FAVICON_SERVICE = (host) =>
        `https://www.google.com/s2/favicons?domain=${encodeURIComponent(host)}&sz=64`;
    let iconRun = 0;

    function loadSiteIcon(origin, img, fallback) {
        const run = ++iconRun;
        const showFallback = () => {
            img.toggleAttribute("hidden", true);
            fallback.toggleAttribute("hidden", false);
        };
        showFallback();
        if (!origin) return;

        let host = "";
        try { host = new URL(origin).hostname; } catch (e) {}
        const sources = [origin + "/favicon.ico"];
        if (host) sources.push(FAVICON_SERVICE(host));

        let idx = 0;
        img.onload = () => {
            if (run !== iconRun) return;
            img.toggleAttribute("hidden", false);
            fallback.toggleAttribute("hidden", true);
        };
        img.onerror = () => {
            if (run !== iconRun) return;
            idx++;
            if (idx < sources.length) img.src = sources[idx];
            else showFallback();
        };
        img.src = sources[0];
    }

    function showSiteInfo(targetUrl, elapsedMs) {
        const link = $("report-url");
        const img = $("site-favicon");
        const fallback = $("site-fallback");
        const meta = $("scan-meta");

        $("report-url-text").textContent = targetUrl || "";

        // Solo se enlaza si es una dirección http(s) válida
        let origin = "";
        try {
            const u = new URL(targetUrl);
            if (u.protocol === "http:" || u.protocol === "https:") origin = u.origin;
        } catch (e) {}
        if (origin) link.setAttribute("href", targetUrl);
        else link.removeAttribute("href");

        loadSiteIcon(origin, img, fallback);

        const ok = Number.isFinite(elapsedMs);
        meta.toggleAttribute("hidden", !ok);
        if (ok) {
            const secs = (elapsedMs / 1000).toLocaleString("es-CL", {
                minimumFractionDigits: 1,
                maximumFractionDigits: 1,
            });
            $("scan-time").textContent = `Revisado en ${secs} s`;
        }
    }

    /* ---------- Anillo de puntaje ---------- */

    const GAUGE_LEN = 2 * Math.PI * 52; // circunferencia del anillo (r = 52)
    let gaugeRun = 0;

    function animateGauge(score) {
        const value = Math.max(0, Math.min(100, Number(score) || 0));
        const arc = $("gauge-arc");
        const label = $("score-value");
        const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
        const run = ++gaugeRun;

        $("gauge").setAttribute("aria-label", `Puntaje de cumplimiento: ${value} de 100`);
        arc.style.strokeDasharray = GAUGE_LEN;
        arc.style.transition = "none";
        arc.style.strokeDashoffset = GAUGE_LEN;
        label.textContent = reduce ? value : 0;

        // Doble requestAnimationFrame: asegura que el navegador pinte el anillo vacío antes de llenarlo
        requestAnimationFrame(() => requestAnimationFrame(() => {
            if (run !== gaugeRun) return;
            arc.style.transition = "";
            arc.style.strokeDashoffset = GAUGE_LEN * (1 - value / 100);
            if (reduce) return;

            const start = performance.now();
            const duration = 1100;
            const tick = (now) => {
                if (run !== gaugeRun) return;
                const p = Math.min(1, (now - start) / duration);
                label.textContent = Math.round(value * (1 - Math.pow(1 - p, 3)));
                if (p < 1) requestAnimationFrame(tick);
            };
            requestAnimationFrame(tick);
        }));
    }

    function pilarName(raw) {
        const found = PILARES.find((p) => p.key === String(raw || "").toLowerCase());
        return found ? found.name : prettify(raw);
    }

    function prettify(text) {
        const t = String(text || "").replace(/_/g, " ").toLowerCase();
        return t.charAt(0).toUpperCase() + t.slice(1);
    }

    /* ---------- Estados de la interfaz ---------- */

    function setBusy(busy) {
        scanning = busy;
        btnIcon.innerHTML = `<use href="#${busy ? "i-loader" : "i-search"}"/>`;
        btnIcon.classList.toggle("spin", busy);
        btnLabel.textContent = busy ? "Revisando" : "Revisar sitio";
        updateButton();
    }

    function updateButton() {
        btnScan.disabled = scanning || !urlInput.value.trim();
    }

    function startProgress() {
        let step = 0;
        loadingStep.textContent = STEPS[0];
        progressFill.style.width = "12%";
        clearInterval(progressTimer);
        progressTimer = setInterval(() => {
            step = Math.min(step + 1, STEPS.length - 1);
            loadingStep.textContent = STEPS[step];
            progressFill.style.width = `${Math.min(95, 12 + step * 16)}%`;
        }, 1800);
    }

    function stopProgress() {
        clearInterval(progressTimer);
    }

    /* ---------- Escaneo progresivo en 2 fases (3 pilares + flujo automático) ---------- */

    async function runProgressiveFlowAudit(targetUrl, parentAuditId, runId) {
        const flowSec = $("flow-section");
        const badge = $("flow-verdict-badge");
        const summaryText = $("flow-summary-text");
        const timeline = $("flow-timeline");

        try {
            const initRes = await fetch("/api/v1/flow-audit", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    url: targetUrl,
                    audit_id: parentAuditId || null,
                }),
            });
            if (runId !== activeFlowRunId) return;
            if (!initRes.ok) {
                const err = await initRes.json().catch(() => ({ detail: initRes.statusText }));
                throw new Error(err.detail || "Error al iniciar auditoría de flujo.");
            }
            const { job_id } = await initRes.json();

            let attempts = 0;
            const maxAttempts = 60;
            let completedResult = null;

            while (attempts < maxAttempts) {
                await new Promise((r) => setTimeout(r, 2000));
                if (runId !== activeFlowRunId) return;
                attempts++;
                const pollRes = await fetch(`/api/v1/flow-audit/${job_id}`);
                if (!pollRes.ok) continue;
                const pollData = await pollRes.json();
                if (runId !== activeFlowRunId) return;
                if (pollData.status === "completed") {
                    completedResult = pollData.result;
                    break;
                } else if (pollData.status === "error") {
                    throw new Error(pollData.error || "Ocurrió un error en el recorrido del flujo.");
                }
            }

            if (runId !== activeFlowRunId) return;
            if (!completedResult) {
                throw new Error("Tiempo de espera agotado al auditar el flujo.");
            }

            appendFlowResults(completedResult, runId);
        } catch (e) {
            if (runId !== activeFlowRunId || !flowSec) return;
            if (badge) {
                badge.className = "badge tone-warn";
                badge.textContent = "No disponible";
            }
            if (summaryText) {
                summaryText.textContent = "No se pudo completar el recorrido automático del flujo: " + (e.message || "Error inesperado.");
            }
            if (timeline) {
                timeline.innerHTML = "";
            }
        }
    }

    /* ---------- Escaneo ---------- */

    async function scan(raw) {
        if (scanning) return;
        const parsed = parseTarget(raw);
        if (parsed.error) {
            errorBox.hidden = true;
            showFieldError(parsed.error);
            return;
        }
        clearFieldError();
        const target = parsed.url;
        urlInput.value = target;
        activeFlowRunId++;

        errorBox.hidden = true;
        results.hidden = true;
        loading.hidden = false;
        setBusy(true);
        startProgress();
        const t0 = performance.now();

        const abortCtrl = new AbortController();
        const timeoutTimer = setTimeout(() => abortCtrl.abort(), 26000);

        try {
            const res = await fetch("/api/v1/scan", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ url: target }),
                signal: abortCtrl.signal,
            });
            clearTimeout(timeoutTimer);

            if (!res.ok) {
                const err = await res.json().catch(() => ({ detail: res.statusText }));
                throw new Error(
                    typeof err.detail === "string" && err.detail
                        ? err.detail
                        : "El servidor respondió con un error."
                );
            }

            const data = await res.json();
            stopProgress();
            loading.hidden = true;
            setBusy(false);
            renderResults(data, performance.now() - t0);
        } catch (e) {
            clearTimeout(timeoutTimer);
            stopProgress();
            loading.hidden = true;
            setBusy(false);
            if (e.name === "AbortError") {
                errorMessage.textContent = "Tiempo de espera agotado (26 segundos). El servidor no respondió a tiempo.";
            } else {
                errorMessage.textContent = e.message || "No pudimos conectar con el servidor.";
            }
            errorBox.hidden = false;
        }
    }

    function renderComparisonAndHistory(data) {
        const compSec = $("comparison-section");
        const badge = $("comparison-badge");
        const content = $("comparison-card-content");
        if (!compSec || !content) return;

        compSec.hidden = false;
        const comp = data.comparison;

        if (comp && comp.has_previous && comp.score_comparison && comp.verdict_transition) {
            const sc = comp.score_comparison;
            const vt = comp.verdict_transition;
            const delta = sc.delta || 0;
            const sign = delta > 0 ? `+${delta}` : `${delta}`;

            let bTone = "info";
            let bText = `Sin cambios (${sign} pts)`;
            if (vt.status === "IMPROVED") {
                bTone = "ok";
                bText = `Evolución Positiva (${sign} pts)`;
            } else if (vt.status === "REGRESSED") {
                bTone = "fail";
                bText = `Regresión Detectada (${sign} pts)`;
            }

            if (badge) {
                badge.className = `badge tone-${bTone}`;
                badge.textContent = bText;
            }

            const prevVerdict = vt.from || vt.from_verdict || "N/A";
            const currVerdict = vt.to || "N/A";
            const elapsedVal = comp.time_elapsed_hours !== undefined ? comp.time_elapsed_hours : comp.elapsed_hours;
            const elapsedStr = elapsedVal !== null && elapsedVal !== undefined
                ? `${elapsedVal} h desde la revisión anterior`
                : "Revisión consecutiva";

            const prevScore = sc.previous_score !== undefined ? sc.previous_score : sc.previous;
            const currScore = sc.current_score !== undefined ? sc.current_score : sc.current;

            // Pilares delta
            let pilaresHtml = "";
            if (Array.isArray(comp.pilares_delta) && comp.pilares_delta.length) {
                pilaresHtml = `
                    <div style="margin-top: 14px; padding-top: 12px; border-top: 1px solid var(--line);">
                        <span class="muted small"><b>Variación por Pilar:</b></span>
                        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; margin-top: 8px;">
                            ${comp.pilares_delta.map((p) => {
                                const d = p.delta || 0;
                                const dSign = d > 0 ? `+${d}` : `${d}`;
                                const dTone = d > 0 ? "ok" : (d < 0 ? "fail" : "info");
                                return `
                                    <div style="background: var(--surface); padding: 10px 12px; border-radius: 8px; border: 1px solid var(--line); display: flex; justify-content: space-between; align-items: center;">
                                        <div>
                                            <div style="font-size: 13px; font-weight: 600;">${esc(pilarName(p.pilar))}</div>
                                            <div class="muted" style="font-size: 12px;">${esc(p.previous_score)} → <b>${esc(p.current_score)}</b> pts</div>
                                        </div>
                                        <span class="badge tone-${dTone}" style="font-size: 12px;">${esc(dSign)}</span>
                                    </div>
                                `;
                            }).join("")}
                        </div>
                    </div>
                `;
            }

            // Trackers diff
            const td = comp.trackers_diff || {};
            const remList = td.remediated || [];
            const regList = td.regressions || [];
            const perList = td.persistent || [];

            const renderTrackerGroup = (title, items, badgeClass, emptyMsg) => {
                if (!items.length) {
                    return `<div style="font-size: 13px;"><span class="muted">${esc(title)}:</span> <span class="muted">${esc(emptyMsg)}</span></div>`;
                }
                const pills = items.map(t => `<span class="badge ${badgeClass}" style="text-transform: none; font-size: 12px; margin: 2px 4px 2px 0;">${esc(t.valor || t.domain_or_name)} (${esc(t.categoria || t.category)})</span>`).join("");
                return `<div style="font-size: 13px; margin-bottom: 6px;"><b>${esc(title)} (${items.length}):</b> <div style="margin-top: 4px; display: flex; flex-wrap: wrap;">${pills}</div></div>`;
            };

            const trackersDiffHtml = `
                <div style="margin-top: 14px; padding-top: 12px; border-top: 1px solid var(--line);">
                    <span class="muted small"><b>Diferencial de Rastreadores y Cookies Pre-Consentimiento:</b></span>
                    <div style="margin-top: 8px; display: flex; flex-direction: column; gap: 6px;">
                        ${renderTrackerGroup("Remediados (Eliminados)", remList, "tone-ok", "0 eliminados")}
                        ${renderTrackerGroup("Nuevas Regresiones", regList, "tone-fail", "0 regresiones nuevas")}
                        ${renderTrackerGroup("Persistentes (No corregidos)", perList, "tone-warn", "0 persistentes")}
                    </div>
                </div>
            `;

            content.innerHTML = `
                <div class="consent-card-grid" style="margin-bottom: 12px;">
                    <div class="consent-item" style="background: var(--surface); padding: 12px 16px; border-radius: 10px; border: 1px solid var(--line);">
                        <span class="muted small">Auditoría Anterior (Antes):</span>
                        <p style="font-size: 16px; margin-top: 4px;"><b>${esc(prettify(prevVerdict))}</b> — <b>${esc(prevScore)}</b>/100 pts</p>
                    </div>
                    <div class="consent-item" style="background: var(--surface); padding: 12px 16px; border-radius: 10px; border: 1px solid var(--line);">
                        <span class="muted small">Auditoría Actual (Después):</span>
                        <p style="font-size: 16px; margin-top: 4px;"><b>${esc(prettify(currVerdict))}</b> — <b>${esc(currScore)}</b>/100 pts</p>
                    </div>
                    <div class="consent-item" style="background: var(--surface); padding: 12px 16px; border-radius: 10px; border: 1px solid var(--line);">
                        <span class="muted small">Delta Evolutivo:</span>
                        <p style="font-size: 16px; margin-top: 4px;"><b>${esc(sign)} pts</b> <span class="muted small">(${esc(elapsedStr)})</span></p>
                    </div>
                </div>
                ${pilaresHtml}
                ${trackersDiffHtml}
                <div class="reaudit-bar">
                    <div class="reaudit-copy">
                        <p class="reaudit-title">Verificar correcciones</p>
                        <p class="reaudit-desc muted small">Ejecuta una nueva revisión de este sitio y compárala con la anterior.</p>
                    </div>
                    <button type="button" id="btn-reaudit-now" class="btn-secondary">
                        ${icon("i-refresh", 16)}<span>Volver a auditar</span>
                    </button>
                </div>
                <div id="domain-history-container" style="margin-top: 14px; padding-top: 12px; border-top: 1px dashed var(--line);"></div>
            `;
        } else {
            if (badge) {
                badge.className = "badge tone-info";
                badge.textContent = "1ª Auditoría (Línea Base)";
            }
            content.innerHTML = `
                <div class="reaudit-bar is-first">
                    <div class="reaudit-copy">
                        <p class="reaudit-title">Primera auditoría registrada para este dominio</p>
                        <p class="reaudit-desc muted small">Ejecuta una segunda revisión o programa una re-auditoría para ver la comparativa de puntaje, pilares y rastreadores.</p>
                    </div>
                    <button type="button" id="btn-reaudit-now" class="btn-primary btn-sm">
                        ${icon("i-refresh", 16)}<span>Volver a auditar</span>
                    </button>
                </div>
                <div id="domain-history-container" style="margin-top: 14px; padding-top: 12px; border-top: 1px dashed var(--line);"></div>
            `;
        }

        const btnReaudit = $("btn-reaudit-now");
        if (btnReaudit && data.target_url) {
            btnReaudit.onclick = () => {
                btnReaudit.disabled = true;
                const ic = btnReaudit.querySelector("svg");
                const lb = btnReaudit.querySelector("span");
                if (ic) ic.classList.add("spin");
                if (lb) lb.textContent = "Auditando...";
                scan(data.target_url, true);
            };
        }

        // Cargar historial evolutivo del dominio desde GET /api/v1/sites/{domain}/history
        try {
            const u = new URL(data.target_url);
            const domain = u.hostname.replace(/^www\./i, "").toLowerCase();
            if (domain) {
                fetch(`/api/v1/sites/${encodeURIComponent(domain)}/history?limit=5`)
                    .then(r => r.ok ? r.json() : null)
                    .then(histData => {
                        const histBox = $("domain-history-container");
                        const timeline = histData && (histData.timeline || histData.history);
                        if (!histBox || !timeline || !timeline.length) return;
                        const rows = timeline.map((h, i) => {
                            const dt = h.executed_at ? new Date(h.executed_at).toLocaleString("es-CL", { dateStyle: "short", timeStyle: "short" }) : "Reciente";
                            const hTone = toneOf(h.verdict);
                            const dVal = h.score_delta_from_previous !== undefined ? h.score_delta_from_previous : h.score_delta;
                            const dStr = dVal === null || dVal === undefined ? "Línea base" : (dVal > 0 ? `+${dVal} pts` : `${dVal} pts`);
                            const tCount = h.trackers_count !== undefined ? h.trackers_count : (h.tracker_count || 0);
                            return `
                                <tr style="border-bottom: 1px solid var(--line); font-size: 13px;">
                                    <td style="padding: 8px 6px;">${i === 0 ? "<b>Actual</b> — " : ""}${esc(dt)}</td>
                                    <td style="padding: 8px 6px;"><span class="badge tone-${hTone}" style="font-size: 11px;">${esc(prettify(h.verdict))}</span></td>
                                    <td style="padding: 8px 6px;"><b>${esc(h.score)}</b>/100</td>
                                    <td style="padding: 8px 6px;">${esc(dStr)}</td>
                                    <td style="padding: 8px 6px;">${esc(tCount)} detectados</td>
                                </tr>
                            `;
                        }).join("");
                        histBox.innerHTML = `
                            <span class="muted small"><b>Historial Evolutivo del Dominio (${esc(histData.domain)} — ${esc(histData.total_audits)} revisiones):</b></span>
                            <div style="overflow-x: auto; margin-top: 8px;">
                                <table style="width: 100%; border-collapse: collapse; text-align: left;">
                                    <thead>
                                        <tr style="border-bottom: 2px solid var(--line); font-size: 12px; color: var(--muted);">
                                            <th style="padding: 6px;">Fecha</th>
                                            <th style="padding: 6px;">Veredicto</th>
                                            <th style="padding: 6px;">Puntaje</th>
                                            <th style="padding: 6px;">Δ Puntaje</th>
                                            <th style="padding: 6px;">Rastreadores</th>
                                        </tr>
                                    </thead>
                                    <tbody>${rows}</tbody>
                                </table>
                            </div>
                        `;
                    })
                    .catch(() => {});
            }
        } catch (_) {}
    }

    function renderConsentBanner(data) {
        const consentSec = $("consent-section");
        if (!consentSec) return;

        const cb = data.consent_banner_audit;
        const fa = data.frames_audit;

        if (cb && cb.banner_detected) {
            consentSec.hidden = false;
            const badge = $("consent-badge");
            const hasReject = cb.has_reject_option;
            const verifiable = cb.buttons_verifiable;
            let cTone = "ok";
            let badgeText = "Conforme";

            if (!verifiable) {
                cTone = "info";
                badgeText = "No verificable pasivamente";
            } else if (!hasReject) {
                cTone = "warn";
                badgeText = cb.has_settings_option ? "2 Pasos (Sin rechazo directo)" : "Sin opción de rechazo";
            }

            if (badge) {
                badge.className = `badge tone-${cTone}`;
                badge.textContent = badgeText;
            }

            const buttonsHtml = (cb.detected_buttons && cb.detected_buttons.length)
                ? cb.detected_buttons.map(b => `<span class="consent-pill">${esc(b)}</span>`).join(" ")
                : '<span class="muted">No se detectaron botones legibles</span>';

            const frameInfo = cb.banner_source_frame
                ? `<p class="consent-meta"><b>Marco de origen:</b> <code>${esc(cb.banner_source_frame)}</code></p>`
                : '<p class="consent-meta"><b>Marco de origen:</b> Frame principal</p>';

            const blockingText = cb.blocks_prior_to_consent === true
                ? '<span class="badge tone-ok">Bloqueo preventivo activo</span>'
                : (cb.blocks_prior_to_consent === false
                    ? '<span class="badge tone-fail">Sin bloqueo preventivo (trackers detectados)</span>'
                    : '<span class="badge tone-info">N/A</span>');

            const framesSummary = fa ? `
                <div class="consent-frames-summary">
                    <p class="small muted">
                        <b>Auditoría de marcos embebidos:</b> Total frames: ${esc(fa.total_frames || 1)} |
                        Terceros: ${esc(fa.third_party_frames || 0)} |
                        CMPs detectados: ${esc(fa.cmp_frames || 0)}
                    </p>
                </div>` : "";

            $("consent-card-content").innerHTML = `
                <div class="consent-card-grid">
                    <div class="consent-item">
                        <span class="muted small">Proveedor CMP:</span>
                        <p><b>${esc(cb.cmp_provider || "Genérico / Heurístico")}</b></p>
                    </div>
                    <div class="consent-item">
                        <span class="muted small">Bloqueo Pre-Consentimiento:</span>
                        <p>${blockingText}</p>
                    </div>
                    <div class="consent-item">
                        <span class="muted small">Opciones de Consentimiento:</span>
                        <p>
                            Aceptar: <b>${cb.has_accept_option ? "Sí" : "No"}</b> |
                            Rechazar: <b>${cb.has_reject_option ? "Sí" : "No"}</b> |
                            Configurar: <b>${cb.has_settings_option ? "Sí" : "No"}</b>
                        </p>
                    </div>
                    <div class="consent-item">
                        <span class="muted small">Verificable Pasivamente:</span>
                        <p><b>${verifiable ? "Sí" : "No (Shadow DOM Cerrado)"}</b></p>
                    </div>
                </div>
                <div class="consent-buttons-row">
                    <span class="muted small">Botones detectados:</span>
                    <div class="consent-pills-list">${buttonsHtml}</div>
                </div>
                ${frameInfo}
                ${framesSummary}
            `;
        } else if (cb && !cb.banner_detected) {
            consentSec.hidden = false;
            const badge = $("consent-badge");
            if (badge) {
                badge.className = "badge tone-info";
                badge.textContent = "No detectado";
            }
            const faSummary = fa ? `
                <div class="consent-frames-summary">
                    <p class="small muted">
                        <b>Auditoría de marcos embebidos:</b> Total frames: ${esc(fa.total_frames || 1)} |
                        Terceros: ${esc(fa.third_party_frames || 0)}
                    </p>
                </div>` : "";
            $("consent-card-content").innerHTML = `
                <p class="muted">No se detectó un banner de consentimiento ni gestor CMP visible en la carga pasiva del sitio.</p>
                ${faSummary}
            `;
        } else {
            consentSec.hidden = true;
        }
    }

    function renderResponsibleParty(data) {
        const respSec = $("responsible-section");
        if (!respSec) return;

        const rp = data.responsible_party_audit;
        if (!rp) {
            respSec.hidden = true;
            return;
        }

        respSec.hidden = false;
        const badge = $("responsible-badge");
        const v = rp.verdict || "OBSERVACION";
        let tone = "ok";
        let badgeText = "Conforme (Art. 14 ter)";

        if (v === "NO_VERIFICABLE") {
            tone = "info";
            badgeText = "No verificable";
        } else if (v === "OBSERVACION" || v === "NO_DETECTADO") {
            tone = "warn";
            badgeText = "Observación de Transparencia";
        }

        if (badge) {
            badge.className = `badge tone-${tone}`;
            badge.textContent = badgeText;
        }

        const isIdentified = rp.identified || rp.representative_found;

        let identDetailsHtml = "";
        if (rp.corporate_name) {
            identDetailsHtml += `<p style="margin: 4px 0 0; font-size: 0.88rem; font-weight: 600; color: var(--text, #fff);">${esc(rp.corporate_name)}</p>`;
        }
        if (rp.detected_rut) {
            identDetailsHtml += `<p style="margin: 2px 0 0; font-size: 0.78rem; font-family: monospace; color: var(--text-muted, #a1a1aa);">RUT: ${esc(rp.detected_rut)}</p>`;
        }
        if (rp.representative_found && !rp.corporate_name) {
            identDetailsHtml += `<p style="margin: 4px 0 0; font-size: 0.82rem; color: var(--text, #fff);">Representante legal mencionado</p>`;
        }

        const identText = isIdentified
            ? `<div style="display: flex; align-items: center; gap: 6px;"><span class="badge tone-ok">Detectado</span></div>${identDetailsHtml}`
            : '<span class="badge tone-warn">No detectado</span>';

        const dpoEmailHtml = rp.dpo_email ? `<p style="margin: 2px 0 0; font-size: 0.75rem;"><code style="font-size: 0.78rem;">${esc(rp.dpo_email)}</code></p>` : '';
        const dpoText = rp.dpo_found
            ? `<span class="badge tone-ok">Indicado</span><p style="margin: 4px 0 0; font-size: 0.8rem; color: var(--text, #fff);">Oficial de Privacidad / DPO</p>${dpoEmailHtml}`
            : '<span class="badge tone-neutral">No especificado (Opcional según Art. 49/50)</span>';

        let channelRows = [];
        if (rp.contact_email) {
            channelRows.push(`<div><span style="font-size: 0.75rem; color: var(--text-muted, #999);">Email:</span> <code style="font-size: 0.78rem;">${esc(rp.contact_email)}</code></div>`);
        }
        if (rp.contact_channels_found && rp.contact_channels_found.includes("formulario")) {
            channelRows.push(`<div><span style="font-size: 0.75rem; color: var(--text-muted, #999);">Formulario:</span> <span class="consent-pill" style="font-size: 0.75rem;">Detectado</span></div>`);
        }
        if (rp.postal_address) {
            channelRows.push(`<div><span style="font-size: 0.75rem; color: var(--text-muted, #999);">Domicilio:</span> <span style="font-size: 0.78rem; color: var(--text, #fff);">${esc(rp.postal_address)}</span></div>`);
        } else if (rp.contact_channels_found && rp.contact_channels_found.includes("domicilio")) {
            channelRows.push(`<div><span style="font-size: 0.75rem; color: var(--text-muted, #999);">Domicilio:</span> <span class="consent-pill" style="font-size: 0.75rem;">Físico detectado</span></div>`);
        }

        const channelsHtml = channelRows.length
            ? `<div style="display: flex; flex-direction: column; gap: 4px; margin-top: 4px;">${channelRows.join("")}</div>`
            : (rp.contact_channels_found && rp.contact_channels_found.length
                ? rp.contact_channels_found.map(c => `<span class="consent-pill">${esc(c.toUpperCase())}</span>`).join(" ")
                : '<span class="muted">Ninguno detectado</span>');

        const disclaimer = (v !== "CUMPLE")
            ? `<p class="consent-meta" style="margin-top: 10px; font-style: italic; font-size: 0.82rem; color: var(--text-muted, #71717a);">
                 <b>Nota técnica:</b> Diagnóstico técnico pasivo de caja negra: la ausencia de detección no implica necesariamente inexistencia jurídica, sino que los datos no se encuentran visibles de forma estructurada en la página pública evaluada.
               </p>`
            : '';

        const content = $("responsible-card-content");
        if (content) {
            content.innerHTML = `
                <div class="responsible-grid" style="display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-top: 8px;">
                    <div class="resp-item" style="background: rgba(255,255,255,0.03); padding: 10px; border-radius: 6px; border: 1px solid rgba(255,255,255,0.07);">
                        <div style="font-size: 0.8rem; color: var(--text-muted, #999); margin-bottom: 4px;">Individualización Empresa / Representante</div>
                        <div>${identText}</div>
                    </div>
                    <div class="resp-item" style="background: rgba(255,255,255,0.03); padding: 10px; border-radius: 6px; border: 1px solid rgba(255,255,255,0.07);">
                        <div style="font-size: 0.8rem; color: var(--text-muted, #999); margin-bottom: 4px;">Encargado de Prevención / DPO</div>
                        <div>${dpoText}</div>
                    </div>
                    <div class="resp-item" style="background: rgba(255,255,255,0.03); padding: 10px; border-radius: 6px; border: 1px solid rgba(255,255,255,0.07);">
                        <div style="font-size: 0.8rem; color: var(--text-muted, #999); margin-bottom: 4px;">Canales de atención habilitados</div>
                        <div>${channelsHtml}</div>
                    </div>
                </div>
                ${disclaimer}
            `;
        }
    }

    function renderCustomSnippets(data) {
        const sec = $("custom-snippets-section");
        const badge = $("custom-snippets-badge");
        const box = $("custom-snippets-content");
        if (!sec || !box) return;

        const snippets = data.custom_snippets || [];
        if (!snippets.length) {
            sec.hidden = true;
            box.innerHTML = "";
            return;
        }

        sec.hidden = false;
        if (badge) {
            badge.className = "badge tone-info";
            badge.textContent = `${snippets.length} ${snippets.length === 1 ? "parche" : "parches"}`;
        }

        box.innerHTML = snippets.map((sn) => {
            const prioTone = sn.priority === "ALTA" ? "fail" : "warn";
            const affected = (sn.affected_items || []).slice(0, 6).map(
                (it) => `<span class="consent-pill" style="font-size:12px;">${esc(it)}</span>`
            ).join(" ");
            return `
                <div class="snippet-card">
                    <div class="snippet-head">
                        <div>
                            <div class="snippet-title-row">
                                <span class="badge tone-${prioTone}" style="font-size:11px;">${esc(sn.priority || "ALTA")}</span>
                                <h4>${esc(sn.title)}</h4>
                            </div>
                            <p class="muted small" style="margin-top:4px;">${esc(sn.description)}</p>
                            ${affected ? `<div class="consent-pills-list" style="margin-top:6px;">${affected}</div>` : ""}
                        </div>
                        <button type="button" class="btn-copy-ticket btn-copy-snippet" title="Copiar parche al portapapeles">
                            Copiar parche
                        </button>
                    </div>
                    <pre class="ticket-content snippet-code"><code>${esc(sn.code)}</code></pre>
                </div>
            `;
        }).join("");
    }

    function renderFindingCardHtml(f, isFlow = false) {
        const t = FINDING_TONE[f.status] || "info";
        const pilarText = isFlow ? `Etapa: ${esc(f.stage_label)}` : esc(pilarName(f.pilar));
        const ticket = f.remediation_ticket
            ? (isFlow
                ? `<div class="ticket">
                       <div class="ticket-head">
                           <p class="ticket-title">${icon("i-wrench", 16)}Cómo corregirlo (${esc(f.stage_label)})</p>
                           ${f.technical_raw ? `<code>${esc(f.technical_raw)}</code>` : ""}
                       </div>
                       <p>${esc(f.remediation_ticket)}</p>
                   </div>`
                : `<div class="ticket">
                       <div class="ticket-head">
                           <p class="ticket-title">${icon("i-wrench", 16)}Instrucción Técnica de Remediación</p>
                           <div class="ticket-actions">
                               ${f.technical_raw ? `<code>${esc(f.technical_raw)}</code>` : ""}
                               <button type="button" class="btn-copy-ticket" title="Copiar instrucción de remediación al portapapeles">Copiar Instrucción</button>
                           </div>
                       </div>
                       <pre class="ticket-content"><code>${esc(f.remediation_ticket)}</code></pre>
                   </div>`)
            : "";

        let itemsHtml = "";
        if (f.items && Array.isArray(f.items) && f.items.length) {
            const isCookie = (f.title || "").toLowerCase().includes("cookie");
            const pillClass = isCookie ? "flow-pill pill-cookie" : "flow-pill pill-domain";
            const itemIcon = icon(isCookie ? "i-cookie" : "i-globe", 13);
            itemsHtml = `<div class="consent-pills-list" style="margin: 8px 0 6px 0; display: flex; flex-wrap: wrap; gap: 6px;">` +
                f.items.map(it => `<span class="${pillClass}" style="font-size: 0.8rem; padding: 2px 8px;">${itemIcon}${esc(it)}</span>`).join("") +
                `</div>`;
        }

        const hasExtra = Boolean(itemsHtml || ticket);
        const extraId = `finding-extra-${++findingSeq}`;
        const toggle = hasExtra
            ? `<button type="button" class="finding-toggle" aria-expanded="false" aria-controls="${extraId}">
                   <span class="finding-toggle-label">${isFlow ? "Ver recomendación" : "Ver instrucción técnica"}</span>
                   ${icon("i-chevron-down", 16)}
               </button>`
            : "";
        const extra = hasExtra
            ? `<div class="finding-extra" id="${extraId}">${itemsHtml}${ticket}</div>`
            : "";

        return `
            <li class="finding tone-${t}${hasExtra ? " is-expandable" : ""}">
                ${icon(TONE_ICON[t], 22)}
                <div class="finding-body">
                    <p class="finding-pilar">${pilarText}</p>
                    <h4>${esc(f.title)}</h4>
                    <p class="finding-detail">${esc(f.detail)}</p>
                    ${toggle}
                    ${extra}
                </div>
            </li>`;
    }

    /* ---------- Desplegar / contraer hallazgos ---------- */

    const btnExpandAll = $("btn-expand-all");
    const expandAllLabel = $("expand-all-label");
    const expandAllIcon = $("expand-all-icon");

    function setFindingOpen(li, open) {
        li.classList.toggle("is-open", open);
        const btn = li.querySelector(".finding-toggle");
        if (btn) btn.setAttribute("aria-expanded", String(open));
    }

    function syncExpandAll() {
        if (!btnExpandAll) return;
        const items = $("findings-list").querySelectorAll(".finding.is-expandable");
        btnExpandAll.hidden = items.length === 0;
        if (!items.length) return;
        const allOpen = Array.from(items).every((li) => li.classList.contains("is-open"));
        btnExpandAll.dataset.state = allOpen ? "open" : "closed";
        expandAllLabel.textContent = allOpen ? "Contraer todo" : "Desplegar todo";
        expandAllIcon.innerHTML = `<use href="#${allOpen ? "i-chevrons-up" : "i-chevrons-down"}"/>`;
    }

    /* ---------- Render del informe estándar + flujo progresivo ---------- */

    function renderResults(data, elapsedMs) {
        const tone = toneOf(data.verdict);
        lastReport = data;
        if (btnPdf) btnPdf.disabled = false;
        pdfError.hidden = true;

        const flowSec = $("flow-section");
        if (flowSec) flowSec.hidden = true;

        $("verdict-band").className = `verdict tone-${tone}`;
        showSiteInfo(data.target_url, elapsedMs);
        $("verdict-title").textContent = prettify(data.verdict);
        $("verdict-summary").textContent = data.verdict_summary || "";
        $("report-date").textContent =
            "Informe generado el " +
            new Date().toLocaleString("es-CL", { dateStyle: "long", timeStyle: "short" });

        $("pilares").innerHTML = PILARES.map(({ key, name, icon: ic }) => {
            const p = data.pilares && data.pilares[key];
            if (!p) return "";
            const t = toneOf(p.status);
            const pct = p.max_score ? Math.round((p.score / p.max_score) * 100) : 0;
            return `
                <div class="pilar tone-${t}">
                    <div class="pilar-head">${icon(ic)}<h3>${esc(name)}</h3></div>
                    <p class="pilar-status">${icon(TONE_ICON[t], 16)}${esc(prettify(p.status))}</p>
                    <div class="track"><div class="fill" style="width:${pct}%"></div></div>
                    <p class="pilar-points">${esc(p.score)} de ${esc(p.max_score)} puntos</p>
                </div>`;
        }).join("");

        renderComparisonAndHistory(data);
        renderConsentBanner(data);
        renderResponsibleParty(data);
        renderCustomSnippets(data);
        if (typeof loadPublicDirectory === "function") loadPublicDirectory();

        const list = $("findings-list");
        if (data.findings && data.findings.length) {
            list.innerHTML = data.findings.map((f) => renderFindingCardHtml(f, false)).join("");
        } else {
            list.innerHTML = '<li class="finding"><p class="muted">No se registraron hallazgos adicionales.</p></li>';
        }
        syncExpandAll();

        // Card de envío instantáneo de diagnóstico y re-auditoría programada
        if (data.verdict !== "NO_ACCESIBLE") {
            scheduleCard.hidden = false;
            scheduleSuccess.hidden = true;
            scheduleForm.hidden = false;

            const allowFutureReaudit = data.verdict === "RECHAZADO" || data.verdict === "CON_OBSERVACIONES";
            const instantRadio = scheduleForm.querySelector('input[name="interval_mode"][value="INSTANT_NOW"]');
            if (instantRadio) instantRadio.checked = true;

            scheduleForm.querySelectorAll('[data-reaudit-only="true"]').forEach((labelEl) => {
                const inp = labelEl.querySelector("input");
                if (inp) inp.disabled = !allowFutureReaudit;
                labelEl.classList.toggle("is-disabled", !allowFutureReaudit);
                labelEl.title = allowFutureReaudit
                    ? ""
                    : "Disponible para sitios con observaciones o rechazados";
            });

            if (typeof syncScheduleModeUI === "function") syncScheduleModeUI();
            setScheduleBusy(false);

            if (!data.audit_id) {
                scheduleError.textContent = "Aviso: La auditoría se ejecutó en modo sin persistencia (la base de datos no devolvió un ID), por lo que no es posible enviar ni calendarizar el correo. Por favor reintenta el escaneo.";
                scheduleError.hidden = false;
                btnSchedule.disabled = true;
            } else {
                scheduleError.hidden = true;
                btnSchedule.disabled = false;
            }
        } else {
            scheduleCard.hidden = true;
        }

        // Fase 2 automática: si Fase 1 detectó flujo comercial, iniciar auditoría de flujo en segundo plano
        const flowDisc = data.flow_discovery;
        if (flowSec && flowDisc && flowDisc.flow_detected) {
            flowSec.hidden = false;
            const badge = $("flow-verdict-badge");
            const summaryText = $("flow-summary-text");
            const timeline = $("flow-timeline");
            const limitDiv = $("flow-limitations");
            const candidateLabels = (flowDisc.candidates || [])
                .map((c) => c.stage_label || c.stage_name)
                .filter(Boolean)
                .join(" → ");

            if (badge) {
                badge.className = "badge tone-info";
                badge.textContent = "Auditando flujo...";
            }
            if (summaryText) {
                summaryText.textContent = candidateLabels
                    ? `Flujo comercial detectado automáticamente (${candidateLabels}). Analizando etapas en segundo plano...`
                    : "Flujo comercial detectado automáticamente. Analizando etapas en segundo plano...";
            }
            if (timeline) {
                timeline.innerHTML = `
                    <div class="flow-stage-card tone-info">
                        <div class="flow-stage-header">
                            <span class="flow-stage-title" style="display:inline-flex;align-items:center;gap:8px;">
                                <svg class="icon spin" width="16" height="16" aria-hidden="true"><use href="#i-loader"/></svg>
                                Recorriendo etapas del flujo de compra/registro (Nivel 0 pasivo)...
                            </span>
                        </div>
                        <p class="muted small">Los resultados de los 3 pilares ya están disponibles; esta sección se actualizará automáticamente al finalizar el recorrido.</p>
                    </div>
                `;
            }
            if (limitDiv) limitDiv.innerHTML = "";

            const runId = ++activeFlowRunId;
            runProgressiveFlowAudit(data.target_url, data.audit_id, runId);
        }

        results.hidden = false;
        results.scrollIntoView({ behavior: "smooth", block: "start" });
        animateGauge(data.score);
    }

    /* ---------- Integración progresiva del informe de flujo multietapa ---------- */

    function appendFlowResults(flowData, runId) {
        if (runId !== activeFlowRunId) return;
        const flowSec = $("flow-section");
        if (!flowSec) return;

        const badge = $("flow-verdict-badge");
        const summaryText = $("flow-summary-text");
        const timeline = $("flow-timeline");
        const limitDiv = $("flow-limitations");

        if (!flowData || !flowData.flow_detected) {
            flowSec.hidden = false;
            if (badge) {
                badge.className = "badge tone-info";
                badge.textContent = "No aplicable";
            }
            if (summaryText) {
                summaryText.textContent = (flowData && flowData.flow_not_detected_reason) ||
                    "No se confirmaron etapas navegables de flujo de compra en el dominio.";
            }
            if (timeline) timeline.innerHTML = "";
            if (limitDiv) limitDiv.innerHTML = "";
            return;
        }

        const tone = toneOf(flowData.flow_verdict);
        flowSec.hidden = false;

        if (badge) {
            badge.className = `badge tone-${tone}`;
            badge.textContent = prettify(flowData.flow_verdict);
        }
        if (summaryText) {
            summaryText.textContent = flowData.flow_verdict_summary || "";
        }
        if (timeline) {
            timeline.innerHTML = (flowData.stages_evaluated || []).map((s, idx) => {
                const sTone = toneOf(s.verdict);
                const domPills = (s.new_tracker_domains || []).map(d => `<span class="flow-pill pill-domain">${icon("i-globe", 13)}${esc(d)}</span>`).join("");
                const ckPills = (s.new_tracker_cookies || []).map(c => `<span class="flow-pill pill-cookie">${icon("i-cookie", 13)}${esc(c)}</span>`).join("");
                const note = s.verification_note ? `<p class="flow-note">${esc(s.verification_note)}</p>` : "";
                return `
                    <div class="flow-stage-card tone-${sTone}">
                        <div class="flow-stage-header">
                            <span class="flow-stage-title">Etapa ${idx + 1}: ${esc(s.stage_label || s.stage_name)}</span>
                            <span class="badge tone-${sTone}">${esc(prettify(s.verdict))}</span>
                        </div>
                        <p class="flow-stage-url"><a href="${esc(s.url)}" target="_blank" rel="noopener">${esc(s.url)}</a></p>
                        <div class="flow-stage-meta">
                            ${domPills || ckPills ? `<span><b>Nuevos rastreadores:</b></span> ${domPills} ${ckPills}` : `<span class="muted">Sin nuevos rastreadores detectados en esta etapa</span>`}
                        </div>
                        ${note}
                    </div>
                `;
            }).join("");
        }

        if (limitDiv) {
            if (flowData.limitations && flowData.limitations.length) {
                limitDiv.innerHTML = `
                    <b>Limitaciones declaradas (Nivel 0 pasivo):</b>
                    <ul>${flowData.limitations.map(l => `<li>${esc(l)}</li>`).join("")}</ul>
                `;
            } else {
                limitDiv.innerHTML = "";
            }
        }

        // Agregar hallazgos del flujo al final de #findings-list sin borrar los hallazgos de los 3 pilares
        const list = $("findings-list");
        if (list && flowData.flow_findings && flowData.flow_findings.length) {
            const extraHtml = flowData.flow_findings.map((f) => renderFindingCardHtml(f, true)).join("");
            if (list.children.length === 1 && list.firstElementChild && list.firstElementChild.textContent.includes("No se registraron hallazgos adicionales")) {
                list.innerHTML = extraHtml;
            } else {
                list.insertAdjacentHTML("beforeend", extraHtml);
            }
        }

        // Combinar payload para que el PDF generado al vuelo incluya 3 pilares + flujo de compra
        if (lastReport) {
            lastReport = {
                ...lastReport,
                flow_verdict: flowData.flow_verdict,
                flow_verdict_summary: flowData.flow_verdict_summary,
                stages_evaluated: flowData.stages_evaluated || [],
                flow_findings: flowData.flow_findings || [],
                limitations: flowData.limitations || [],
            };
        }
    }

    /* ---------- Descarga del informe en PDF (servicio del backend) ---------- */

    const btnPdf = $("btn-pdf");
    const pdfIcon = $("pdf-icon");
    const pdfLabel = $("pdf-label");
    const pdfError = $("pdf-error");
    let lastReport = null;
    if (btnPdf) btnPdf.disabled = true;

    function setPdfBusy(busy) {
        btnPdf.disabled = busy;
        pdfIcon.innerHTML = `<use href="#${busy ? "i-loader" : "i-download"}"/>`;
        pdfIcon.classList.toggle("spin", busy);
        pdfLabel.textContent = busy ? "Generando PDF..." : "Descargar informe PDF";
    }

    /* ---------- Re-calendarización automática (RF-SCHED-01, RF-SCHED-02) ---------- */

    const scheduleCard = $("schedule-card");
    const scheduleForm = $("schedule-form");
    const scheduleEmail = $("schedule-email");
    const scheduleCustomWrap = $("schedule-custom-wrap");
    const scheduleCustomDate = $("schedule-custom-date");
    const btnSchedule = $("btn-schedule");
    const scheduleBtnIcon = $("schedule-btn-icon");
    const scheduleBtnLabel = $("schedule-btn-label");
    const scheduleSuccess = $("schedule-success");
    const scheduleSuccessTitle = $("schedule-success-title");
    const scheduleSuccessDesc = $("schedule-success-desc");
    const btnScheduleAgain = $("btn-schedule-again");
    const scheduleError = $("schedule-error");

    function formatLocalDatetimeInput(dateObj) {
        const pad = (n) => String(n).padStart(2, "0");
        return `${dateObj.getFullYear()}-${pad(dateObj.getMonth() + 1)}-${pad(dateObj.getDate())}T${pad(dateObj.getHours())}:${pad(dateObj.getMinutes())}`;
    }

    function getSelectedIntervalMode() {
        const modeInput = document.querySelector('input[name="interval_mode"]:checked');
        return modeInput ? modeInput.value : "INSTANT_NOW";
    }

    function syncScheduleModeUI() {
        const mode = getSelectedIntervalMode();
        const isInstant = mode === "INSTANT_NOW";
        const isCustom = mode === "CUSTOM_DATE";

        if (scheduleCustomWrap) {
            scheduleCustomWrap.hidden = !isCustom;
            if (isCustom && scheduleCustomDate) {
                const minDt = new Date(Date.now() + 2 * 60 * 1000);
                scheduleCustomDate.min = formatLocalDatetimeInput(minDt);
                if (!scheduleCustomDate.value) {
                    const defaultDt = new Date(Date.now() + 24 * 60 * 60 * 1000);
                    defaultDt.setSeconds(0, 0);
                    scheduleCustomDate.value = formatLocalDatetimeInput(defaultDt);
                }
            }
        }

        if (scheduleBtnIcon && !scheduleBtnIcon.classList.contains("spin")) {
            scheduleBtnIcon.innerHTML = `<use href="#${isInstant ? "i-mail" : "i-calendar"}"/>`;
        }
        if (scheduleBtnLabel && !btnSchedule.disabled) {
            scheduleBtnLabel.textContent = isInstant
                ? "Enviar diagnóstico al correo"
                : "Programar re-auditoría";
        }
    }

    function setScheduleBusy(busy) {
        const isInstant = getSelectedIntervalMode() === "INSTANT_NOW";
        btnSchedule.disabled = busy;
        scheduleBtnIcon.innerHTML = `<use href="#${busy ? "i-loader" : (isInstant ? "i-mail" : "i-calendar")}"/>`;
        scheduleBtnIcon.classList.toggle("spin", busy);
        if (busy) {
            scheduleBtnLabel.textContent = isInstant ? "Enviando diagnóstico..." : "Programando...";
        } else {
            scheduleBtnLabel.textContent = isInstant ? "Enviar diagnóstico al correo" : "Programar re-auditoría";
        }
    }

    if (scheduleForm) {
        scheduleForm.addEventListener("change", (ev) => {
            if (ev.target && ev.target.name === "interval_mode") {
                scheduleError.hidden = true;
                syncScheduleModeUI();
            }
        });
    }

    if (btnScheduleAgain) {
        btnScheduleAgain.addEventListener("click", () => {
            scheduleSuccess.hidden = true;
            scheduleForm.hidden = false;
            scheduleError.hidden = true;
            syncScheduleModeUI();
        });
    }

    async function handleScheduleSubmit(e) {
        e.preventDefault();
        scheduleError.hidden = true;
        scheduleSuccess.hidden = true;

        if (!lastReport || !lastReport.audit_id) {
            scheduleError.textContent = "No se puede continuar: la auditoría actual no posee un ID de registro guardado en la base de datos (PostgreSQL).";
            scheduleError.hidden = false;
            return;
        }

        const email = scheduleEmail.value.trim();
        if (!email || !email.includes("@")) {
            scheduleError.textContent = "Por favor ingresa un correo electrónico válido.";
            scheduleError.hidden = false;
            return;
        }

        const interval_mode = getSelectedIntervalMode();
        const payload = {
            audit_id: lastReport.audit_id,
            email: email,
            interval_mode: interval_mode,
        };

        if (interval_mode === "CUSTOM_DATE") {
            const rawVal = scheduleCustomDate ? scheduleCustomDate.value : "";
            if (!rawVal) {
                scheduleError.textContent = "Por favor selecciona una fecha y hora para programar la re-auditoría.";
                scheduleError.hidden = false;
                return;
            }
            const parsedDate = new Date(rawVal);
            if (Number.isNaN(parsedDate.getTime()) || parsedDate.getTime() <= Date.now() + 30000) {
                scheduleError.textContent = "La fecha y hora seleccionada debe ser posterior al momento actual.";
                scheduleError.hidden = false;
                return;
            }
            payload.custom_scheduled_at = parsedDate.toISOString();
        }

        setScheduleBusy(true);

        try {
            const res = await fetch("/api/v1/schedules", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload)
            });

            if (!res.ok) {
                const err = await res.json().catch(() => ({ detail: res.statusText }));
                throw new Error(typeof err.detail === "string" ? err.detail : "Error al procesar la solicitud.");
            }

            const data = await res.json();
            if (interval_mode === "INSTANT_NOW") {
                if (scheduleSuccessTitle) scheduleSuccessTitle.textContent = "Diagnóstico enviado al correo";
                scheduleSuccessDesc.textContent = `Se envió el diagnóstico y el informe PDF a ${data.email}.`;
            } else {
                const dateStr = new Date(data.scheduled_at).toLocaleString("es-CL", { dateStyle: "long", timeStyle: "short" });
                if (scheduleSuccessTitle) scheduleSuccessTitle.textContent = "Re-auditoría programada";
                scheduleSuccessDesc.textContent = `${data.message} Fecha programada: ${dateStr}.`;
            }
            scheduleSuccess.hidden = false;
            scheduleForm.hidden = true;
        } catch (err) {
            scheduleError.textContent = "No se pudo completar la acción: " + err.message;
            scheduleError.hidden = false;
        } finally {
            setScheduleBusy(false);
        }
    }


    async function downloadPdf() {
        if (!lastReport) return;
        pdfError.hidden = true;
        setPdfBusy(true);
        try {
            // Genera el informe PDF usando el payload completo en memoria
            // para garantizar paridad visual absoluta con banner, frames y responsable (AC-REP-02)
            const res = await fetch("/api/v1/audits/generate-pdf", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(lastReport),
            });
            if (!res.ok) throw new Error("El servidor no pudo generar el PDF.");
            const blobUrl = URL.createObjectURL(await res.blob());
            const a = document.createElement("a");
            a.href = blobUrl;
            const disposition = res.headers.get("Content-Disposition") || "";
            const match = disposition.match(/filename="?([^";]+)"?/);
            a.download = match ? match[1] : "DataCheck_Auditoria.pdf";
            document.body.appendChild(a);
            a.click();
            a.remove();
            URL.revokeObjectURL(blobUrl);
        } catch (e) {
            pdfError.textContent = "No se pudo descargar el PDF: " + e.message;
            pdfError.hidden = false;
        } finally {
            setPdfBusy(false);
        }
    }

    /* ---------- Eventos ---------- */

    form.addEventListener("submit", (e) => {
        e.preventDefault();
        scan(urlInput.value);
    });

    urlInput.addEventListener("input", () => {
        clearFieldError();
        updateButton();
    });

    document.addEventListener("click", (e) => {
        const toggleBtn = e.target.closest(".finding-toggle");
        if (toggleBtn) {
            const li = toggleBtn.closest(".finding");
            setFindingOpen(li, !li.classList.contains("is-open"));
            syncExpandAll();
            return;
        }

        const copyBtn = e.target.closest(".btn-copy-ticket");
        if (copyBtn) {
            const ticketCard = copyBtn.closest(".ticket, .snippet-card");
            const codeEl = ticketCard ? ticketCard.querySelector(".ticket-content") : null;
            const textToCopy = codeEl ? codeEl.innerText : "";
            if (textToCopy) {
                navigator.clipboard.writeText(textToCopy).then(() => {
                    const originalText = copyBtn.textContent;
                    copyBtn.textContent = "¡Copiado!";
                    copyBtn.classList.add("copied");
                    setTimeout(() => {
                        copyBtn.textContent = originalText;
                        copyBtn.classList.remove("copied");
                    }, 2000);
                }).catch(() => {
                    copyBtn.textContent = "Error al copiar";
                });
            }
            return;
        }

        const dirScanBtn = e.target.closest(".btn-dir-scan");
        if (dirScanBtn && dirScanBtn.dataset.domain) {
            const target = "https://" + dirScanBtn.dataset.domain;
            urlInput.value = target;
            updateButton();
            window.scrollTo({ top: 0, behavior: "smooth" });
            scan(target);
        }
    });

    btnPdf.addEventListener("click", downloadPdf);
    if (btnExpandAll) {
        btnExpandAll.addEventListener("click", () => {
            const open = btnExpandAll.dataset.state !== "open";
            $("findings-list").querySelectorAll(".finding.is-expandable").forEach((li) => setFindingOpen(li, open));
            syncExpandAll();
        });
    }
    scheduleForm.addEventListener("submit", handleScheduleSubmit);


    /* ---------- Tema claro / oscuro ---------- */

    const themeBtn = $("theme-toggle");
    const themeIcon = $("theme-icon");

    function applyTheme(theme) {
        document.documentElement.dataset.theme = theme;
        const dark = theme === "dark";
        themeIcon.setAttribute("href", dark ? "#i-sun" : "#i-moon");
        const label = dark ? "Cambiar a tema claro" : "Cambiar a tema oscuro";
        themeBtn.setAttribute("aria-label", label);
        themeBtn.title = label;
    }

    applyTheme(document.documentElement.dataset.theme === "dark" ? "dark" : "light");

    themeBtn.addEventListener("click", () => {
        const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
        applyTheme(next);
        try { localStorage.setItem("datacheck-theme", next); } catch (e) {}
    });

    /* ---------- Bookmarklet y ?url= ---------- */

    const bookmarklet = $("bookmarklet-link");
    bookmarklet.href =
        "javascript:(function(){var u=encodeURIComponent(window.location.href);" +
        `window.open('${window.location.origin}/?url='+u,'_blank');})();`;
    // Dentro de DataCheck solo sirve arrastrarlo a la barra de marcadores.
    bookmarklet.addEventListener("click", (e) => e.preventDefault());

    const queryUrl = new URLSearchParams(window.location.search).get("url");
    if (queryUrl) {
        urlInput.value = queryUrl;
        updateButton();
        setTimeout(() => scan(queryUrl), 300);
    }

    /* ---------- Directorio Público de Sitios Auditados ---------- */

    let dirOffset = 0;
    const DIR_LIMIT = 10;

    async function loadPublicDirectory() {
        const tbody = $("dir-table-body");
        if (!tbody) return;

        const verdictEl = $("dir-verdict-filter");
        const sortEl = $("dir-sort-select");
        const verdict = verdictEl ? verdictEl.value : "ALL";
        const sort = sortEl ? sortEl.value : "most_audited";

        try {
            const res = await fetch(
                `/api/v1/public/directory?verdict=${encodeURIComponent(verdict)}&sort=${encodeURIComponent(sort)}&limit=${DIR_LIMIT}&offset=${dirOffset}`
            );
            if (!res.ok) throw new Error("No se pudo cargar el directorio público.");
            const data = await res.json();
            const stats = data.stats || {};

            const kpiTotal = $("dir-kpi-total");
            const kpiComp = $("dir-kpi-compliance");
            const kpiTrackers = $("dir-kpi-trackers");
            if (kpiTotal) kpiTotal.textContent = stats.total_sites_audited ?? 0;
            if (kpiComp) kpiComp.textContent = `${stats.compliance_rate_percent ?? 0}%`;
            if (kpiTrackers) {
                const tops = stats.top_trackers || [];
                kpiTrackers.innerHTML = tops.length
                    ? tops.map((t) => `<span class="consent-pill" style="font-size:12px;">${esc(t)}</span>`).join(" ")
                    : '<span class="muted small">Sin rastreadores registrados aún</span>';
            }

            const items = data.items || [];
            if (!items.length) {
                tbody.innerHTML = '<tr><td colspan="7" class="muted" style="text-align:center; padding: 20px;">No hay sitios registrados para el filtro seleccionado.</td></tr>';
            } else {
                tbody.innerHTML = items.map((it) => {
                    const tone = toneOf(it.latest_verdict);
                    const dt = it.last_audited_at
                        ? new Date(it.last_audited_at).toLocaleString("es-CL", { dateStyle: "short", timeStyle: "short" })
                        : "—";
                    return `
                        <tr>
                            <td><strong>${esc(it.domain)}</strong></td>
                            <td><span class="badge tone-${tone}" style="font-size:11px;">${esc(prettify(it.latest_verdict))}</span></td>
                            <td><strong>${esc(it.latest_score)}</strong>/100</td>
                            <td>${esc(it.detected_trackers_count)}</td>
                            <td>${esc(it.audit_count)}</td>
                            <td class="muted small">${esc(dt)}</td>
                            <td>
                                <button type="button" class="btn-ghost btn-dir-scan" data-domain="${esc(it.domain)}" style="height:30px; padding:0 10px; font-size:12px;">
                                    Auditar
                                </button>
                            </td>
                        </tr>
                    `;
                }).join("");
            }

            const pag = $("dir-pagination");
            const prevBtn = $("dir-prev-btn");
            const nextBtn = $("dir-next-btn");
            const pageInfo = $("dir-page-info");
            const total = data.total_items || 0;
            if (pag) {
                pag.hidden = total <= DIR_LIMIT;
                if (prevBtn) prevBtn.disabled = dirOffset <= 0;
                if (nextBtn) nextBtn.disabled = dirOffset + DIR_LIMIT >= total;
                if (pageInfo) {
                    const from = total ? dirOffset + 1 : 0;
                    const to = Math.min(dirOffset + DIR_LIMIT, total);
                    pageInfo.textContent = `Mostrando ${from}–${to} de ${total} sitios`;
                }
            }
        } catch (err) {
            tbody.innerHTML = '<tr><td colspan="7" class="muted" style="text-align:center; padding: 20px;">No se pudo consultar el directorio público en este momento.</td></tr>';
        }
    }

    if ($("dir-verdict-filter")) {
        $("dir-verdict-filter").addEventListener("change", () => {
            dirOffset = 0;
            loadPublicDirectory();
        });
    }
    if ($("dir-sort-select")) {
        $("dir-sort-select").addEventListener("change", () => {
            dirOffset = 0;
            loadPublicDirectory();
        });
    }
    if ($("dir-refresh-btn")) {
        $("dir-refresh-btn").addEventListener("click", loadPublicDirectory);
    }
    if ($("dir-prev-btn")) {
        $("dir-prev-btn").addEventListener("click", () => {
            dirOffset = Math.max(0, dirOffset - DIR_LIMIT);
            loadPublicDirectory();
        });
    }
    if ($("dir-next-btn")) {
        $("dir-next-btn").addEventListener("click", () => {
            dirOffset += DIR_LIMIT;
            loadPublicDirectory();
        });
    }

    loadPublicDirectory();
});
