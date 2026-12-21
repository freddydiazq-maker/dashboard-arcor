/* ==========================================================================
   DASHBOARD ARCOR | ISOLA FOODS — SPA Read-Only + AES-256-CBC/HMAC + Excel
   ========================================================================== */

(() => {
  "use strict";

  const MONTH_NAMES = [
    "enero", "febrero", "marzo", "abril", "mayo", "junio",
    "julio", "agosto", "septiembre", "octubre", "noviembre", "diciembre"
  ];
  const MONTH_SHORT = [
    "Ene", "Feb", "Mar", "Abr", "May", "Jun",
    "Jul", "Ago", "Sep", "Oct", "Nov", "Dic"
  ];

  // Exclusiones exactas configuradas en DASHBOARD - ARCOR.pbix
  const EXCLUDED_ACTIVE_BRANDS = new Set(["ALKA ICE", "NIKOLO", "POOSH", "SAPITO"]);
  const EXCLUDED_ALMA_DETALLE = new Set(["LAG97", "MON97", "MON98", "SUC98", "VLN99", "ZUL98", "CCS04"]);
  const EXCLUDED_ALMA_TABLA = new Set(["VLN99", "ZUL98", "SUC98"]);

  // Paleta Power BI CY26SU07
  const PBI_COLORS = [
    "#118DFF", "#12239E", "#E66C37", "#6B007B", "#E044A7",
    "#744EC2", "#D9B300", "#D64550", "#197278", "#1AAB40"
  ];

  // Estado global de la aplicación
  const state = {
    data: null,
    currentPage: "RESUMEN",
    unidad: "CAJAS", // Selección por defecto en DASHBOARD - ARCOR.pbix
    selectedMarcas: new Set(),
    selectedMeses: new Set(),
    selectedCanales: new Set(),
    selectedSucursales: new Set(),
    productoQuery: "",
    // Cross-filters interactivos (al hacer clic en visuales)
    crossMes: null,
    crossCanal: null,
    crossMarca: null,
    crossProducto: null,
    crossSku: null,
    // Opciones de visualización
    resumenBarLevel: "marca", // "marca" | "producto"
    detalleCanalColMode: "year", // "year" | "yearmonth"
    expandedMarcas: new Set(),
    allMarcasExpanded: false,
    searchDetalleCanal: "",
    searchDetalleInv: "",
    searchTablaMain: "",
    tablaSort: { key: "vts", dir: "desc" },
    // Instancias ECharts
    charts: {},
    // Caché de datasets actuales para exportación directa a Excel
    exports: {}
  };

  // ==================== CRIPTOGRAFÍA (PBKDF2-SHA256 + AES-256-CBC + HMAC-SHA256) ====================
  function base64ToBytes(b64) {
    const bin = atob(b64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }

  async function decryptPayload(encObj, username, password) {
    const enc = new TextEncoder();
    const secret = `${username.trim().toLowerCase()}:${password}`;
    const salt = base64ToBytes(encObj.salt);
    const iv = base64ToBytes(encObj.iv);
    const mac = base64ToBytes(encObj.mac);
    const ciphertext = base64ToBytes(encObj.ct);
    const iterations = encObj.iter || 200000;

    // 1) Derivar 64 bytes (32 AES + 32 HMAC) via PBKDF2-SHA256
    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      enc.encode(secret),
      "PBKDF2",
      false,
      ["deriveBits"]
    );
    const derivedBits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations },
      keyMaterial,
      512
    );
    const derivedBytes = new Uint8Array(derivedBits);
    const aesKeyBytes = derivedBytes.slice(0, 32);
    const hmacKeyBytes = derivedBytes.slice(32, 64);

    // 2) Verificar HMAC-SHA256(salt || iv || ciphertext) antes de descifrar
    const hmacKey = await crypto.subtle.importKey(
      "raw",
      hmacKeyBytes,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );
    const macInput = new Uint8Array(salt.length + iv.length + ciphertext.length);
    macInput.set(salt, 0);
    macInput.set(iv, salt.length);
    macInput.set(ciphertext, salt.length + iv.length);

    const valid = await crypto.subtle.verify("HMAC", hmacKey, mac, macInput);
    if (!valid) {
      throw new Error("AUTH_FAILED");
    }

    // 3) Descifrar AES-256-CBC
    const aesKey = await crypto.subtle.importKey(
      "raw",
      aesKeyBytes,
      { name: "AES-CBC" },
      false,
      ["decrypt"]
    );
    const plainBuf = await crypto.subtle.decrypt({ name: "AES-CBC", iv }, aesKey, ciphertext);

    // 4) Si viene comprimido en gzip (encObj.gz === true), descomprimir
    let jsonText;
    if (encObj.gz && typeof DecompressionStream !== "undefined") {
      const ds = new DecompressionStream("gzip");
      const stream = new Blob([plainBuf]).stream().pipeThrough(ds);
      jsonText = await new Response(stream).text();
    } else {
      jsonText = new TextDecoder("utf-8").decode(plainBuf);
    }
    return JSON.parse(jsonText);
  }

  // ==================== LOGIN ====================
  async function handleLogin(evt) {
    evt.preventDefault();
    const userEl = document.getElementById("login-user");
    const passEl = document.getElementById("login-pass");
    const errEl = document.getElementById("login-error");
    const btn = document.getElementById("login-submit");
    const txt = btn.querySelector(".btn-login-text");
    const spn = btn.querySelector(".btn-login-spinner");

    errEl.classList.add("hidden");
    btn.disabled = true;
    txt.classList.add("hidden");
    spn.classList.remove("hidden");

    try {
      const resp = await fetch(`data.enc?v=${Date.now()}`, { cache: "no-store" });
      if (!resp.ok) {
        throw new Error("DATA_MISSING");
      }
      const encObj = await resp.json();
      const decrypted = await decryptPayload(encObj, userEl.value, passEl.value);

      state.data = normalizeDataset(decrypted);
      passEl.value = "";
      document.getElementById("login-screen").classList.add("hidden");
      document.getElementById("app-shell").classList.remove("hidden");
      initDashboard();
    } catch (err) {
      if (err.message === "DATA_MISSING") {
        errEl.textContent = "No se encontró el archivo de datos cifrado (data.enc). Ejecuta primero el script de actualización.";
      } else if (err.message === "AUTH_FAILED") {
        errEl.textContent = "Usuario o clave incorrectos. Verifica tus credenciales.";
      } else {
        errEl.textContent = "Error al abrir los datos cifrados. Verifica que el navegador soporte HTTPS/localhost.";
        console.error(err);
      }
      errEl.classList.remove("hidden");
    } finally {
      btn.disabled = false;
      txt.classList.remove("hidden");
      spn.classList.add("hidden");
    }
  }

  function logout() {
    state.data = null;
    state.exports = {};
    Object.values(state.charts).forEach((ch) => {
      try { ch.dispose(); } catch (_) {}
    });
    state.charts = {};
    document.getElementById("app-shell").classList.add("hidden");
    document.getElementById("login-screen").classList.remove("hidden");
    document.getElementById("login-user").focus();
  }

  // ==================== NORMALIZACIÓN Y CÁLCULOS DAX ====================
  function normalizeDataset(raw) {
    const meta = raw.meta || {};
    const asOfStr = meta.asOfDate || new Date().toISOString().slice(0, 10);
    const [ay, am, ad] = asOfStr.split("-").map(Number);

    // Replicación exacta de DiasHabilesTotales y DiasHabilesTranscurridos del modelo DAX
    const diasHabilesTotales = countWeekdays(ay, am, 1, new Date(ay, am, 0).getDate());
    const yest = new Date(ay, am - 1, ad - 1);
    const diasHabilesTrans = countWeekdays(
      yest.getFullYear(),
      yest.getMonth() + 1,
      1,
      yest.getDate()
    );

    const sales = (raw.sales || []).map((r) => ({
      y: Number(r.y),
      m: Number(r.m),
      mod: (r.mod || "").trim() || "(Sin Canal)",
      mar: (r.mar || "").trim() || "(En blanco)",
      sku: (r.sku || "").trim() || "",
      prod: (r.prod || "").trim() || "",
      pnew: (r.pnew || "").trim() || (r.prod || "").trim() || "(En blanco)",
      suc: (r.suc || "").trim() || "(Sin Sucursal)",
      c: Number(r.c) || 0,
      d: Number(r.d) || 0
    }));

    const stock = (raw.stock || []).map((r) => ({
      sku: (r.sku || "").trim(),
      alma: (r.alma || "").trim(),
      prod: (r.prod || "").trim(),
      mar: (r.mar || "").trim() || "(En blanco)",
      pnew: (r.pnew || "").trim() || (r.prod || "").trim() || "(En blanco)",
      q: Number(r.q) || 0
    }));

    return {
      meta: {
        ...meta,
        asOfDate: asOfStr,
        currentYear: ay,
        prevYear: ay - 1,
        prev2Year: ay - 2,
        currentMonth: am,
        diasHabilesTotales,
        diasHabilesTrans: Math.max(1, diasHabilesTrans)
      },
      sales,
      stock
    };
  }

  function countWeekdays(year, month1Based, startDay, endDay) {
    let count = 0;
    for (let d = startDay; d <= endDay; d++) {
      const dow = new Date(year, month1Based - 1, d).getDay(); // 0=Dom, 6=Sab
      if (dow >= 1 && dow <= 5) count++;
    }
    return count;
  }

  function getVal(row) {
    return state.unidad === "$" ? row.d : row.c;
  }

  function fmtVal(val, compact = false) {
    if (val === null || val === undefined || isNaN(val)) return "--";
    const isMoney = state.unidad === "$";
    if (compact) {
      const abs = Math.abs(val);
      let s;
      if (abs >= 1e6) s = (val / 1e6).toLocaleString("es-VE", { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + " M";
      else if (abs >= 1e3) s = (val / 1e3).toLocaleString("es-VE", { minimumFractionDigits: 1, maximumFractionDigits: 1 }) + " mil";
      else s = val.toLocaleString("es-VE", { maximumFractionDigits: 0 });
      return isMoney ? `$${s}` : s;
    }
    const formatted = Math.round(val).toLocaleString("es-VE");
    return isMoney ? `$${formatted}` : formatted;
  }

  function fmtNum(val) {
    if (val === null || val === undefined || isNaN(val)) return "0";
    return Math.round(val).toLocaleString("es-VE");
  }

  function fmtPct(val) {
    if (val === null || val === undefined || !isFinite(val)) return "0,0%";
    const pct = val * 100;
    const sign = pct > 0 ? "+" : "";
    return `${sign}${pct.toLocaleString("es-VE", { minimumFractionDigits: 1, maximumFractionDigits: 1 })}%`;
  }

  function varColor(val, palette = "kpi") {
    if (val === null || !isFinite(val) || Math.abs(val) < 1e-9) return "#D9B300";
    if (palette === "combo") return val > 0 ? "#18BB26" : "#C83116";
    if (palette === "marcas") return val > 0 ? "#1BA830" : "#C62222";
    return val > 0 ? "#12C333" : "#D91A1A";
  }

  // Filtrado central de ventas (soporta omitir un cross-filter para el visual fuente)
  function getFilteredSales(opts = {}) {
    const { skipCrossMes = false, skipCrossCanal = false, skipCrossMarca = false, skipCrossProducto = false, skipCrossSku = false } = opts;
    const prodQ = state.productoQuery.trim().toLowerCase();

    return state.data.sales.filter((r) => {
      if (state.selectedMarcas.size > 0 && !state.selectedMarcas.has(r.mar)) return false;
      if (state.selectedMeses.size > 0 && !state.selectedMeses.has(r.m)) return false;
      if (state.selectedCanales.size > 0 && !state.selectedCanales.has(r.mod)) return false;
      if (state.selectedSucursales.size > 0 && !state.selectedSucursales.has(r.suc)) return false;
      if (prodQ && !r.pnew.toLowerCase().includes(prodQ) && !r.prod.toLowerCase().includes(prodQ) && !r.sku.toLowerCase().includes(prodQ)) return false;

      if (!skipCrossMes && state.crossMes !== null && r.m !== state.crossMes) return false;
      if (!skipCrossCanal && state.crossCanal !== null && r.mod !== state.crossCanal) return false;
      if (!skipCrossMarca && state.crossMarca !== null && r.mar !== state.crossMarca) return false;
      if (!skipCrossProducto && state.crossProducto !== null && r.pnew !== state.crossProducto) return false;
      if (!skipCrossSku && state.crossSku !== null && r.sku !== state.crossSku) return false;
      return true;
    });
  }

  function getFilteredStock(excludedAlmas) {
    const prodQ = state.productoQuery.trim().toLowerCase();
    return state.data.stock.filter((r) => {
      if (excludedAlmas && excludedAlmas.has(r.alma)) return false;
      if (state.selectedMarcas.size > 0 && !state.selectedMarcas.has(r.mar)) return false;
      if (state.crossMarca !== null && r.mar !== state.crossMarca) return false;
      if (state.crossProducto !== null && r.pnew !== state.crossProducto) return false;
      if (state.crossSku !== null && r.sku !== state.crossSku) return false;
      if (prodQ && !r.pnew.toLowerCase().includes(prodQ) && !r.prod.toLowerCase().includes(prodQ) && !r.sku.toLowerCase().includes(prodQ)) return false;
      return true;
    });
  }

  // Cálculo exacto de medidas DAX sobre un conjunto de filas
  function computeMetrics(rows) {
    const { currentYear, prevYear, prev2Year, currentMonth, diasHabilesTotales, diasHabilesTrans } = state.data.meta;
    let v2024 = 0, v2025 = 0, v2026 = 0;
    let mesesCerrados2026 = 0, mesActual2026 = 0, sply = 0;

    for (const r of rows) {
      const v = getVal(r);
      if (r.y === prev2Year) v2024 += v;
      else if (r.y === prevYear) {
        v2025 += v;
        if (r.m <= currentMonth) sply += v;
      } else if (r.y === currentYear) {
        v2026 += v;
        if (r.m < currentMonth) mesesCerrados2026 += v;
        else if (r.m === currentMonth) mesActual2026 += v;
      }
    }

    const vtsMesActualProy = (mesActual2026 / diasHabilesTrans) * diasHabilesTotales;
    const ytd2026Proy = mesesCerrados2026 + vtsMesActualProy;
    const varProy = sply !== 0 ? (ytd2026Proy / sply) - 1 : -1;
    const varGrafico = v2025 !== 0 ? (v2026 / v2025 === 0 ? 0 : (v2026 / v2025) - 1) : 0;

    return { v2024, v2025, v2026, sply, ytd2026Proy, varProy, varGrafico };
  }

  // ==================== INICIALIZACIÓN DE CONTROLES ====================
  function initDashboard() {
    const meta = state.data.meta;
    document.getElementById("meta-updated").textContent = `Actualizado: ${meta.updatedAt || meta.asOfDate}`;
    document.getElementById("demo-badge").classList.toggle("hidden", !meta.isDemo);

    document.getElementById("lbl-vts-2024").textContent = `VTS ${meta.prev2Year}`;
    document.getElementById("lbl-vts-2025").textContent = `VTS ${meta.prevYear}`;
    document.getElementById("lbl-vts-2026").textContent = `VTS ${meta.currentYear}`;
    document.getElementById("kpi-proy-hint").textContent =
      `Corte ${meta.asOfDate} · Días hábiles: ${meta.diasHabilesTrans} / ${meta.diasHabilesTotales} (${MONTH_NAMES[meta.currentMonth - 1]})`;

    populateFilters();
    initCharts();
    renderAll();
  }

  function populateFilters() {
    const marcas = [...new Set(state.data.sales.map((r) => r.mar))].sort();
    const canales = [...new Set(state.data.sales.map((r) => r.mod))].sort();
    const sucursales = [...new Set(state.data.sales.map((r) => r.suc))].sort();

    // Dropdown MARCA
    const marcaList = document.getElementById("marca-list");
    marcaList.innerHTML = "";
    marcas.forEach((m) => {
      const lbl = document.createElement("label");
      lbl.className = "dropdown-item";
      lbl.dataset.name = m.toLowerCase();
      lbl.innerHTML = `<input type="checkbox" value="${escapeHtml(m)}" /> <span>${escapeHtml(m)}</span>`;
      const cb = lbl.querySelector("input");
      cb.addEventListener("change", () => {
        if (cb.checked) state.selectedMarcas.add(m);
        else state.selectedMarcas.delete(m);
        updateMarcaBtnText();
        renderAll();
      });
      marcaList.appendChild(lbl);
    });

    // Selects del panel de filtros adicionales
    const selMes = document.getElementById("filter-mes");
    selMes.innerHTML = MONTH_NAMES.map((name, i) => `<option value="${i + 1}">${capitalize(name)}</option>`).join("");

    const selCanal = document.getElementById("filter-canal");
    selCanal.innerHTML = canales.map((c) => `<option value="${escapeHtml(c)}">${escapeHtml(c)}</option>`).join("");

    const selSuc = document.getElementById("filter-sucursal");
    selSuc.innerHTML = sucursales.map((s) => `<option value="${escapeHtml(s)}">${escapeHtml(s)}</option>`).join("");

    updateMarcaBtnText();
  }

  function updateMarcaBtnText() {
    const txt = document.getElementById("marca-btn-text");
    if (state.selectedMarcas.size === 0) txt.textContent = "Todas";
    else if (state.selectedMarcas.size === 1) txt.textContent = [...state.selectedMarcas][0];
    else txt.textContent = `${state.selectedMarcas.size} marcas`;
  }

  function initCharts() {
    state.charts.mensual = echarts.init(document.getElementById("chart-resumen-mensual"));
    state.charts.canales = echarts.init(document.getElementById("chart-resumen-canales"));
    state.charts.marcas = echarts.init(document.getElementById("chart-resumen-marcas"));
    state.charts.varMarcas = echarts.init(document.getElementById("chart-detalle-var-marcas"));

    // Cross-filtering en clics
    state.charts.mensual.on("click", (params) => {
      const m = (params.dataIndex ?? -1) + 1;
      if (m >= 1 && m <= 12) {
        state.crossMes = state.crossMes === m ? null : m;
        renderAll();
      }
    });

    state.charts.canales.on("click", (params) => {
      if (params.name) {
        state.crossCanal = state.crossCanal === params.name ? null : params.name;
        renderAll();
      }
    });

    state.charts.marcas.on("click", (params) => {
      if (!params.name) return;
      if (state.resumenBarLevel === "marca") {
        state.crossMarca = state.crossMarca === params.name ? null : params.name;
      } else {
        state.crossProducto = state.crossProducto === params.name ? null : params.name;
      }
      renderAll();
    });

    state.charts.varMarcas.on("click", (params) => {
      if (params.name) {
        state.crossMarca = state.crossMarca === params.name ? null : params.name;
        renderAll();
      }
    });

    window.addEventListener("resize", () => {
      Object.values(state.charts).forEach((ch) => ch && ch.resize());
    });
  }

  // ==================== RENDER PRINCIPAL ====================
  function renderAll() {
    if (!state.data) return;
    renderActiveChips();

    if (state.currentPage === "RESUMEN") {
      renderResumen();
    } else if (state.currentPage === "DETALLE") {
      renderDetalle();
    } else if (state.currentPage === "TABLA") {
      renderTabla();
    }

    setTimeout(() => {
      Object.values(state.charts).forEach((ch) => ch && ch.resize());
    }, 30);
  }

  function renderActiveChips() {
    const wrap = document.getElementById("active-chips");
    const chips = [];

    if (state.selectedMarcas.size > 0) {
      chips.push({ label: `Marca: ${[...state.selectedMarcas].join(", ")}`, clear: () => clearMarcas() });
    }
    if (state.selectedMeses.size > 0) {
      const names = [...state.selectedMeses].sort((a, b) => a - b).map((m) => MONTH_SHORT[m - 1]);
      chips.push({ label: `Mes: ${names.join(", ")}`, clear: () => { state.selectedMeses.clear(); syncMultiSelect("filter-mes", state.selectedMeses); renderAll(); } });
    }
    if (state.selectedCanales.size > 0) {
      chips.push({ label: `Canal: ${[...state.selectedCanales].join(", ")}`, clear: () => { state.selectedCanales.clear(); syncMultiSelect("filter-canal", state.selectedCanales); renderAll(); } });
    }
    if (state.selectedSucursales.size > 0) {
      chips.push({ label: `Sucursal: ${state.selectedSucursales.size}`, clear: () => { state.selectedSucursales.clear(); syncMultiSelect("filter-sucursal", state.selectedSucursales); renderAll(); } });
    }
    if (state.productoQuery.trim()) {
      chips.push({ label: `Producto contiene: "${state.productoQuery.trim()}"`, clear: () => { state.productoQuery = ""; document.getElementById("filter-producto-search").value = ""; renderAll(); } });
    }
    if (state.crossMes !== null) {
      chips.push({ label: `Mes (clic): ${capitalize(MONTH_NAMES[state.crossMes - 1])}`, clear: () => { state.crossMes = null; renderAll(); } });
    }
    if (state.crossCanal !== null) {
      chips.push({ label: `Canal (clic): ${state.crossCanal}`, clear: () => { state.crossCanal = null; renderAll(); } });
    }
    if (state.crossMarca !== null) {
      chips.push({ label: `Marca (clic): ${state.crossMarca}`, clear: () => { state.crossMarca = null; renderAll(); } });
    }
    if (state.crossProducto !== null) {
      chips.push({ label: `SKU (clic): ${state.crossProducto}`, clear: () => { state.crossProducto = null; renderAll(); } });
    }
    if (state.crossSku !== null) {
      chips.push({ label: `Cód. SKU (clic): ${state.crossSku}`, clear: () => { state.crossSku = null; renderAll(); } });
    }

    const drawerCount =
      (state.selectedMeses.size > 0 ? 1 : 0) +
      (state.selectedCanales.size > 0 ? 1 : 0) +
      (state.selectedSucursales.size > 0 ? 1 : 0) +
      (state.productoQuery.trim() ? 1 : 0);

    const badge = document.getElementById("active-filter-badge");
    badge.textContent = String(drawerCount);
    badge.classList.toggle("hidden", drawerCount === 0);

    document.getElementById("btn-reset-all").classList.toggle("hidden", chips.length === 0);

    if (chips.length === 0) {
      wrap.innerHTML = `<span class="chip-info">Mostrando todos los datos (${state.unidad}) · Haz clic en cualquier barra, porción o fila para filtrar dinámicamente</span>`;
      return;
    }

    wrap.innerHTML = "";
    chips.forEach((c) => {
      const span = document.createElement("span");
      span.className = "filter-chip";
      span.innerHTML = `${escapeHtml(c.label)} <button type="button" title="Quitar filtro">×</button>`;
      span.querySelector("button").addEventListener("click", c.clear);
      wrap.appendChild(span);
    });
  }

  // ==================== PÁGINA 1: RESUMEN ====================
  function renderResumen() {
    const meta = state.data.meta;
    const rows = getFilteredSales();
    const kpi = computeMetrics(rows);

    // 1) KPIs
    document.getElementById("kpi-vts-2024").textContent = fmtVal(kpi.v2024, true);
    document.getElementById("kpi-vts-2025").textContent = fmtVal(kpi.v2025, true);
    document.getElementById("kpi-vts-2026").textContent = fmtVal(kpi.v2026, true);
    const varEl = document.getElementById("kpi-var-proy");
    varEl.textContent = fmtPct(kpi.varProy);
    varEl.style.color = varColor(kpi.varProy, "kpi");
    document.getElementById("kpi-var-sub").textContent =
      `Proy: ${fmtVal(kpi.ytd2026Proy, true)} vs SPLY: ${fmtVal(kpi.sply, true)}`;

    state.exports.resumen_kpis = {
      sheetName: "KPIs Resumen",
      fileName: `Resumen_KPIs_${state.unidad}`,
      rows: [
        { Indicador: `VTS ${meta.prev2Year}`, Unidad: state.unidad, Valor: round2(kpi.v2024) },
        { Indicador: `VTS ${meta.prevYear}`, Unidad: state.unidad, Valor: round2(kpi.v2025) },
        { Indicador: `VTS ${meta.currentYear}`, Unidad: state.unidad, Valor: round2(kpi.v2026) },
        { Indicador: `YTD ${meta.currentYear} Proyectado`, Unidad: state.unidad, Valor: round2(kpi.ytd2026Proy) },
        { Indicador: `SPLY (${meta.prevYear} YTD)`, Unidad: state.unidad, Valor: round2(kpi.sply) },
        { Indicador: "VAR% PROY", Unidad: "%", Valor: Number((kpi.varProy * 100).toFixed(2)) }
      ]
    };

    // 2) Combo Mensual (skipCrossMes para poder comparar todos los meses y alternar)
    const rowsMes = getFilteredSales({ skipCrossMes: true });
    const byMonth = Array.from({ length: 12 }, (_, idx) => ({ m: idx + 1, vPrev: 0, vCurr: 0 }));
    for (const r of rowsMes) {
      if (r.m >= 1 && r.m <= 12) {
        const v = getVal(r);
        if (r.y === meta.prevYear) byMonth[r.m - 1].vPrev += v;
        else if (r.y === meta.currentYear) byMonth[r.m - 1].vCurr += v;
      }
    }

    const barData = byMonth.map((b) => {
      const ratio = b.vPrev !== 0 ? b.vCurr / b.vPrev : 0;
      const varPct = ratio === 0 ? 0 : ratio - 1;
      const dimmed = state.crossMes !== null && state.crossMes !== b.m;
      return {
        value: Number((varPct * 100).toFixed(1)),
        itemStyle: {
          color: varColor(varPct, "combo"),
          opacity: dimmed ? 0.3 : 0.92,
          borderRadius: varPct >= 0 ? [3, 3, 0, 0] : [0, 0, 3, 3]
        }
      };
    });

    state.charts.mensual.setOption({
      tooltip: {
        trigger: "axis",
        axisPointer: { type: "shadow" },
        formatter: (params) => {
          const mName = capitalize(params[0]?.axisValue || "");
          const lines = [`<strong>${mName}</strong>`];
          params.forEach((p) => {
            const valStr = p.seriesName === "VAR%" ? `${p.value}%` : fmtVal(p.value);
            lines.push(`${p.marker} ${p.seriesName}: <strong>${valStr}</strong>`);
          });
          return lines.join("<br/>");
        }
      },
      legend: { top: 4, data: ["VAR%", String(meta.prevYear), String(meta.currentYear)] },
      grid: { left: 56, right: 64, top: 40, bottom: 32 },
      xAxis: {
        type: "category",
        data: MONTH_NAMES.map(capitalize),
        axisLabel: { fontSize: 11 }
      },
      yAxis: [
        {
          type: "value",
          axisLabel: { formatter: "{value}%", fontSize: 11 },
          splitLine: { lineStyle: { type: "dashed", color: "#e5e5e5" } }
        },
        {
          type: "value",
          axisLabel: { formatter: (v) => fmtVal(v, true), fontSize: 11 },
          splitLine: { show: false }
        }
      ],
      series: [
        {
          name: "VAR%",
          type: "bar",
          yAxisIndex: 0,
          barMaxWidth: 34,
          label: {
            show: true,
            position: "top",
            fontSize: 10.5,
            fontWeight: 700,
            formatter: (p) => (p.value === 0 ? "" : `${p.value > 0 ? "+" : ""}${p.value}%`)
          },
          data: barData
        },
        {
          name: String(meta.prevYear),
          type: "line",
          yAxisIndex: 1,
          symbol: "circle",
          symbolSize: 7,
          lineStyle: { width: 2.5, color: "#118DFF" },
          itemStyle: { color: "#118DFF" },
          data: byMonth.map((b) => round2(b.vPrev))
        },
        {
          name: String(meta.currentYear),
          type: "line",
          yAxisIndex: 1,
          symbol: "circle",
          symbolSize: 8,
          lineStyle: { width: 3, color: "#12239E" },
          itemStyle: { color: "#12239E" },
          data: byMonth.map((b) => round2(b.vCurr))
        }
      ]
    }, true);

    state.exports.resumen_mensual = {
      sheetName: "Ventas Mes a Mes",
      fileName: `Ventas_Variacion_Mensual_${state.unidad}`,
      rows: byMonth.map((b) => {
        const ratio = b.vPrev !== 0 ? b.vCurr / b.vPrev : 0;
        const varPct = ratio === 0 ? 0 : (ratio - 1) * 100;
        return {
          Mes: capitalize(MONTH_NAMES[b.m - 1]),
          [`Ventas ${meta.prevYear} (${state.unidad})`]: round2(b.vPrev),
          [`Ventas ${meta.currentYear} (${state.unidad})`]: round2(b.vCurr),
          "VAR%": Number(varPct.toFixed(1))
        };
      })
    };

    // 3) Torta: PESO DE CANALES EN AÑO ACTUAL
    const rowsCan = getFilteredSales({ skipCrossCanal: true }).filter((r) => r.y === meta.currentYear);
    const canalMap = new Map();
    for (const r of rowsCan) {
      canalMap.set(r.mod, (canalMap.get(r.mod) || 0) + getVal(r));
    }
    const canalArr = [...canalMap.entries()]
      .map(([name, value]) => ({ name, value: round2(value) }))
      .filter((x) => x.value > 0)
      .sort((a, b) => b.value - a.value);
    const totalCanal = canalArr.reduce((s, x) => s + x.value, 0);

    state.charts.canales.setOption({
      tooltip: {
        trigger: "item",
        formatter: (p) => `<strong>${p.name}</strong><br/>${fmtVal(p.value)} (${p.percent}%)`
      },
      legend: {
        orient: "vertical",
        right: 6,
        top: "middle",
        textStyle: { fontSize: 10.5 }
      },
      color: PBI_COLORS,
      series: [
        {
          name: "Canales",
          type: "pie",
          radius: ["0%", "72%"],
          center: ["29%", "50%"],
          label: {
            show: true,
            position: "inside",
            formatter: "{d}%",
            color: "#ffffff",
            fontSize: 10.5,
            fontWeight: 700
          },
          labelLine: { show: false },
          data: canalArr.map((item) => ({
            ...item,
            itemStyle: {
              opacity: state.crossCanal && state.crossCanal !== item.name ? 0.35 : 1
            }
          }))
        }
      ]
    }, true);

    state.exports.resumen_canales = {
      sheetName: "Peso Canales",
      fileName: `Peso_Canales_${meta.currentYear}_${state.unidad}`,
      rows: canalArr.map((c) => ({
        Canal: c.name,
        [`Ventas ${meta.currentYear} (${state.unidad})`]: c.value,
        "Participación %": totalCanal ? Number(((c.value / totalCanal) * 100).toFixed(2)) : 0
      }))
    };

    // 4) Barras horizontales: PESO DE MARCAS Y SKU EN AÑO ACTUAL
    const isMarca = state.resumenBarLevel === "marca";
    const rowsBar = getFilteredSales(isMarca ? { skipCrossMarca: true } : { skipCrossProducto: true })
      .filter((r) => r.y === meta.currentYear);

    const barMap = new Map();
    for (const r of rowsBar) {
      const k = isMarca ? r.mar : r.pnew;
      barMap.set(k, (barMap.get(k) || 0) + getVal(r));
    }
    const barAll = [...barMap.entries()]
      .map(([name, value]) => ({ name, value: round2(value) }))
      .filter((x) => x.value > 0)
      .sort((a, b) => b.value - a.value);

    const totalBar = barAll.reduce((s, x) => s + x.value, 0);
    const barTop = barAll.slice(0, isMarca ? 20 : 18).reverse(); // ECharts horizontal va de abajo hacia arriba

    state.charts.marcas.setOption({
      tooltip: {
        trigger: "axis",
        axisPointer: { type: "shadow" },
        formatter: (params) => {
          const p = params[0];
          const pct = totalBar ? ((p.value / totalBar) * 100).toFixed(1) : "0.0";
          return `<strong>${p.name}</strong><br/>${fmtVal(p.value)} (${pct}%)`;
        }
      },
      grid: { left: 128, right: 24, top: 10, bottom: 26 },
      xAxis: {
        type: "value",
        axisLabel: { formatter: (v) => fmtVal(v, true), fontSize: 10 },
        splitLine: { lineStyle: { type: "dashed", color: "#eee" } }
      },
      yAxis: {
        type: "category",
        data: barTop.map((x) => x.name),
        axisLabel: {
          fontSize: 10,
          width: 118,
          overflow: "truncate"
        }
      },
      series: [
        {
          type: "bar",
          barMaxWidth: 20,
          data: barTop.map((x) => {
            const activeCross = isMarca ? state.crossMarca : state.crossProducto;
            const dimmed = activeCross !== null && activeCross !== x.name;
            return {
              value: x.value,
              itemStyle: {
                color: "#118DFF",
                opacity: dimmed ? 0.3 : 1,
                borderRadius: [0, 3, 3, 0]
              }
            };
          })
        }
      ]
    }, true);

    state.exports.resumen_marcas = {
      sheetName: isMarca ? "Peso Marcas" : "Peso SKUs",
      fileName: `Peso_${isMarca ? "Marcas" : "SKUs"}_${meta.currentYear}_${state.unidad}`,
      rows: barAll.map((x) => ({
        [isMarca ? "MARCA" : "PRODUCTO"]: x.name,
        [`Ventas ${meta.currentYear} (${state.unidad})`]: x.value,
        "Participación %": totalBar ? Number(((x.value / totalBar) * 100).toFixed(2)) : 0
      }))
    };
  }

  // ==================== PÁGINA 2: DETALLE ====================
  function renderDetalle() {
    const meta = state.data.meta;
    const years = [meta.prev2Year, meta.prevYear, meta.currentYear];

    // 1) Matriz DETALLE MARCAS (MARCA -> COD ARTICULO / PRODUCTO NEW x AÑO)
    const rowsDM = getFilteredSales({ skipCrossMarca: true });
    const brandGroups = new Map();
    for (const r of rowsDM) {
      if (!years.includes(r.y)) continue;
      if (!brandGroups.has(r.mar)) {
        brandGroups.set(r.mar, { mar: r.mar, vals: { [years[0]]: 0, [years[1]]: 0, [years[2]]: 0 }, children: new Map() });
      }
      const bg = brandGroups.get(r.mar);
      const v = getVal(r);
      bg.vals[r.y] += v;
      const ck = `${r.sku}|||${r.pnew}`;
      if (!bg.children.has(ck)) {
        bg.children.set(ck, { sku: r.sku, pnew: r.pnew, vals: { [years[0]]: 0, [years[1]]: 0, [years[2]]: 0 } });
      }
      bg.children.get(ck).vals[r.y] += v;
    }

    const brandList = [...brandGroups.values()].sort((a, b) => b.vals[meta.currentYear] - a.vals[meta.currentYear]);
    const totalsY = { [years[0]]: 0, [years[1]]: 0, [years[2]]: 0 };
    brandList.forEach((b) => years.forEach((y) => (totalsY[y] += b.vals[y])));

    const dmWrap = document.getElementById("table-detalle-marcas");
    if (brandList.length === 0) {
      dmWrap.innerHTML = `<div class="empty-state">Sin datos para los filtros seleccionados</div>`;
    } else {
      let html = `<table class="pbi-table"><thead><tr><th>MARCAS</th>${years.map((y) => `<th class="num">${y}</th>`).join("")}</tr></thead><tbody>`;
      for (const b of brandList) {
        const isExp = state.allMarcasExpanded || state.expandedMarcas.has(b.mar);
        const isSel = state.crossMarca === b.mar;
        html += `<tr class="clickable ${isSel ? "selected-row" : ""}" data-mar="${escapeHtml(b.mar)}">
          <td><button type="button" class="exp-btn" data-exp="${escapeHtml(b.mar)}">${isExp ? "−" : "+"}</button><strong>${escapeHtml(b.mar)}</strong></td>
          ${years.map((y) => `<td class="num">${fmtVal(b.vals[y])}</td>`).join("")}
        </tr>`;
        if (isExp) {
          const kids = [...b.children.values()].sort((a, c) => c.vals[meta.currentYear] - a.vals[meta.currentYear]);
          for (const k of kids) {
            html += `<tr class="child-row">
              <td title="${escapeHtml(k.pnew)}">${escapeHtml(k.sku ? `${k.sku} · ${k.pnew}` : k.pnew)}</td>
              ${years.map((y) => `<td class="num">${fmtVal(k.vals[y])}</td>`).join("")}
            </tr>`;
          }
        }
      }
      html += `</tbody><tfoot><tr><td>Total</td>${years.map((y) => `<td class="num">${fmtVal(totalsY[y])}</td>`).join("")}</tr></tfoot></table>`;
      dmWrap.innerHTML = html;

      dmWrap.querySelectorAll(".exp-btn").forEach((btn) => {
        btn.addEventListener("click", (e) => {
          e.stopPropagation();
          const m = btn.dataset.exp;
          if (state.expandedMarcas.has(m)) state.expandedMarcas.delete(m);
          else state.expandedMarcas.add(m);
          renderDetalle();
        });
      });
      dmWrap.querySelectorAll("tr[data-mar]").forEach((tr) => {
        tr.addEventListener("click", () => {
          const m = tr.dataset.mar;
          state.crossMarca = state.crossMarca === m ? null : m;
          renderAll();
        });
      });
    }

    // Exportación Excel (incluye nivel SKU completo)
    const expDM = [];
    for (const b of brandList) {
      const kids = [...b.children.values()].sort((a, c) => c.vals[meta.currentYear] - a.vals[meta.currentYear]);
      for (const k of kids) {
        expDM.push({
          MARCA: b.mar,
          SKU: k.sku,
          PRODUCTO: k.pnew,
          [String(years[0])]: round2(k.vals[years[0]]),
          [String(years[1])]: round2(k.vals[years[1]]),
          [String(years[2])]: round2(k.vals[years[2]])
        });
      }
    }
    state.exports.detalle_marcas = {
      sheetName: "Detalle Marcas",
      fileName: `Detalle_Marcas_${state.unidad}`,
      rows: expDM
    };

    // 2) Gráfico VAR % YTD - MARCAS (Activas) — excluye ALKA ICE, NIKOLO, POOSH, SAPITO
    const activeBrandMap = new Map();
    for (const r of rowsDM) {
      if (EXCLUDED_ACTIVE_BRANDS.has(r.mar.toUpperCase())) continue;
      if (!activeBrandMap.has(r.mar)) activeBrandMap.set(r.mar, []);
      activeBrandMap.get(r.mar).push(r);
    }

    const activeVarArr = [...activeBrandMap.entries()]
      .map(([mar, rws]) => {
        const met = computeMetrics(rws);
        return { mar, varProy: met.varProy, ytdProy: met.ytd2026Proy, sply: met.sply };
      })
      .filter((x) => x.sply > 0 || x.ytdProy > 0)
      .sort((a, b) => b.varProy - a.varProy);

    state.charts.varMarcas.setOption({
      tooltip: {
        trigger: "axis",
        axisPointer: { type: "shadow" },
        formatter: (params) => {
          const idx = params[0].dataIndex;
          const item = activeVarArr[idx];
          return `<strong>${item.mar}</strong><br/>VAR% PROY: <strong>${fmtPct(item.varProy)}</strong><br/>YTD Proy: ${fmtVal(item.ytdProy)}<br/>SPLY: ${fmtVal(item.sply)}`;
        }
      },
      grid: { left: 48, right: 16, top: 28, bottom: 48 },
      xAxis: {
        type: "category",
        data: activeVarArr.map((x) => x.mar),
        axisLabel: { fontSize: 10.5, fontWeight: 700, interval: 0, rotate: activeVarArr.length > 8 ? 22 : 0 }
      },
      yAxis: {
        type: "value",
        axisLabel: { formatter: "{value}%", fontSize: 10.5 },
        splitLine: { lineStyle: { type: "dashed", color: "#eaeaea" } }
      },
      series: [
        {
          type: "bar",
          barMaxWidth: 42,
          label: {
            show: true,
            position: "top",
            fontSize: 10.5,
            fontWeight: 700,
            formatter: (p) => `${p.value > 0 ? "+" : ""}${p.value}%`
          },
          data: activeVarArr.map((x) => ({
            value: Number((x.varProy * 100).toFixed(1)),
            itemStyle: {
              color: varColor(x.varProy, "marcas"),
              opacity: state.crossMarca && state.crossMarca !== x.mar ? 0.3 : 1,
              borderRadius: x.varProy >= 0 ? [3, 3, 0, 0] : [0, 0, 3, 3]
            }
          }))
        }
      ]
    }, true);

    state.exports.detalle_var_marcas = {
      sheetName: "VAR% Marcas Activas",
      fileName: `VAR_YTD_Marcas_Activas_${state.unidad}`,
      rows: activeVarArr.map((x) => ({
        MARCA: x.mar,
        [`YTD ${meta.currentYear} Proyectado (${state.unidad})`]: round2(x.ytdProy),
        [`SPLY ${meta.prevYear} (${state.unidad})`]: round2(x.sply),
        "VAR% PROY": Number((x.varProy * 100).toFixed(1))
      }))
    };

    // 3) Matriz DETALLE CANAL-SKU-DESCRIPCIÓN-AÑO-MES
    const rowsDC = getFilteredSales();
    const qDC = state.searchDetalleCanal.trim().toLowerCase();
    const isYM = state.detalleCanalColMode === "yearmonth";

    const colKeysSet = new Set();
    const rowMap = new Map();
    for (const r of rowsDC) {
      if (!years.includes(r.y)) continue;
      if (qDC && !r.mod.toLowerCase().includes(qDC) && !r.sku.toLowerCase().includes(qDC) && !r.prod.toLowerCase().includes(qDC)) continue;
      const rk = `${r.mod}|||${r.sku}|||${r.prod}`;
      const ck = isYM ? `${r.y}-${String(r.m).padStart(2, "0")}` : String(r.y);
      colKeysSet.add(ck);
      if (!rowMap.has(rk)) {
        rowMap.set(rk, { canal: r.mod, sku: r.sku, desc: r.prod, vals: {} });
      }
      const rec = rowMap.get(rk);
      rec.vals[ck] = (rec.vals[ck] || 0) + getVal(r);
    }

    const colKeys = [...colKeysSet].sort();
    const dcRows = [...rowMap.values()].sort((a, b) =>
      a.canal.localeCompare(b.canal) || a.sku.localeCompare(b.sku) || a.desc.localeCompare(b.desc)
    );

    const dcWrap = document.getElementById("table-detalle-canal");
    if (dcRows.length === 0) {
      dcWrap.innerHTML = `<div class="empty-state">Sin registros para mostrar</div>`;
    } else {
      const colLabels = colKeys.map((ck) => {
        if (!isYM) return ck;
        const [yy, mm] = ck.split("-");
        return `${MONTH_SHORT[Number(mm) - 1]} ${yy.slice(2)}`;
      });
      let html = `<table class="pbi-table"><thead><tr><th>CANAL</th><th>SKU</th><th>DESCRIPCIÓN</th>${colLabels.map((c) => `<th class="num">${c}</th>`).join("")}</tr></thead><tbody>`;
      for (const rec of dcRows) {
        html += `<tr>
          <td>${escapeHtml(rec.canal)}</td>
          <td>${escapeHtml(rec.sku)}</td>
          <td class="wrap-col">${escapeHtml(rec.desc)}</td>
          ${colKeys.map((ck) => `<td class="num">${rec.vals[ck] ? fmtVal(rec.vals[ck]) : ""}</td>`).join("")}
        </tr>`;
      }
      html += `</tbody></table>`;
      dcWrap.innerHTML = html;
    }

    state.exports.detalle_canal_sku = {
      sheetName: "Detalle Canal SKU",
      fileName: `Detalle_Canal_SKU_${isYM ? "AnoMes" : "Ano"}_${state.unidad}`,
      rows: dcRows.map((rec) => {
        const obj = { CANAL: rec.canal, SKU: rec.sku, DESCRIPCIÓN: rec.desc };
        colKeys.forEach((ck) => {
          const label = isYM ? `${MONTH_SHORT[Number(ck.split("-")[1]) - 1]} ${ck.split("-")[0]}` : ck;
          obj[label] = round2(rec.vals[ck] || 0);
        });
        return obj;
      })
    };

    // 4) Tabla INVENTARIO ACTUAL - SKU (excluye LAG97, MON97, MON98, SUC98, VLN99, ZUL98, CCS04)
    const stkRows = getFilteredStock(EXCLUDED_ALMA_DETALLE);
    const qInv = state.searchDetalleInv.trim().toLowerCase();
    const invMap = new Map();
    for (const s of stkRows) {
      if (qInv && !s.sku.toLowerCase().includes(qInv) && !s.pnew.toLowerCase().includes(qInv)) continue;
      if (!invMap.has(s.sku)) invMap.set(s.sku, { sku: s.sku, pnew: s.pnew, q: 0 });
      invMap.get(s.sku).q += s.q;
    }
    const invArr = [...invMap.values()].sort((a, b) => b.q - a.q);
    const totalInv = invArr.reduce((sum, x) => sum + x.q, 0);

    const invWrap = document.getElementById("table-detalle-inv");
    if (invArr.length === 0) {
      invWrap.innerHTML = `<div class="empty-state">Sin inventario disponible</div>`;
    } else {
      let html = `<table class="pbi-table"><thead><tr><th>co_art</th><th class="num">Suma de stock_act</th></tr></thead><tbody>`;
      for (const x of invArr) {
        const sel = state.crossSku === x.sku;
        html += `<tr class="clickable ${sel ? "selected-row" : ""}" data-sku="${escapeHtml(x.sku)}" title="${escapeHtml(x.pnew)}">
          <td>${escapeHtml(x.sku)}</td>
          <td class="num">${fmtNum(x.q)}</td>
        </tr>`;
      }
      html += `</tbody><tfoot><tr><td>Total</td><td class="num">${fmtNum(totalInv)}</td></tr></tfoot></table>`;
      invWrap.innerHTML = html;

      invWrap.querySelectorAll("tr[data-sku]").forEach((tr) => {
        tr.addEventListener("click", () => {
          const sk = tr.dataset.sku;
          state.crossSku = state.crossSku === sk ? null : sk;
          renderAll();
        });
      });
    }

    state.exports.detalle_inventario = {
      sheetName: "Inventario Actual SKU",
      fileName: "Inventario_Actual_SKU",
      rows: invArr.map((x) => ({
        co_art: x.sku,
        PRODUCTO: x.pnew,
        stock_act: round2(x.q)
      }))
    };
  }

  // ==================== PÁGINA 3: TABLA ====================
  function renderTabla() {
    const meta = state.data.meta;
    const stkRows = getFilteredStock(EXCLUDED_ALMA_TABLA);
    const salesRows = getFilteredSales().filter((r) => r.y === meta.currentYear);

    const map = new Map();
    for (const s of stkRows) {
      const k = s.sku || s.pnew;
      if (!map.has(k)) map.set(k, { sku: s.sku, pnew: s.pnew, vts: 0, stock: 0 });
      map.get(k).stock += s.q;
    }
    for (const r of salesRows) {
      const k = r.sku || r.pnew;
      if (!map.has(k)) map.set(k, { sku: r.sku, pnew: r.pnew, vts: 0, stock: 0 });
      map.get(k).vts += getVal(r);
    }

    const q = state.searchTablaMain.trim().toLowerCase();
    let list = [...map.values()].filter((x) => {
      if (x.vts === 0 && x.stock === 0) return false;
      if (q && !x.sku.toLowerCase().includes(q) && !x.pnew.toLowerCase().includes(q)) return false;
      return true;
    });

    const { key, dir } = state.tablaSort;
    const mult = dir === "asc" ? 1 : -1;
    list.sort((a, b) => {
      if (key === "sku" || key === "pnew") return a[key].localeCompare(b[key]) * mult;
      return (a[key] - b[key]) * mult;
    });

    const totVts = list.reduce((s, x) => s + x.vts, 0);
    const totStk = list.reduce((s, x) => s + x.stock, 0);
    const arrow = (k) => (state.tablaSort.key === k ? (state.tablaSort.dir === "asc" ? " ▲" : " ▼") : "");

    const wrap = document.getElementById("table-main-vts-stock");
    if (list.length === 0) {
      wrap.innerHTML = `<div class="empty-state">Sin datos para mostrar</div>`;
    } else {
      let html = `<table class="pbi-table"><thead><tr>
        <th class="sortable" data-sort="sku">co_art${arrow("sku")}</th>
        <th class="sortable" data-sort="pnew">PRODUCTO NEW${arrow("pnew")}</th>
        <th class="sortable num" data-sort="vts">VTS (${state.unidad})${arrow("vts")}</th>
        <th class="sortable num" data-sort="stock">STOCK${arrow("stock")}</th>
      </tr></thead><tbody>`;

      for (const x of list) {
        html += `<tr>
          <td>${escapeHtml(x.sku)}</td>
          <td class="wrap-col">${escapeHtml(x.pnew)}</td>
          <td class="num">${fmtVal(x.vts)}</td>
          <td class="num">${fmtNum(x.stock)}</td>
        </tr>`;
      }
      html += `</tbody><tfoot><tr>
        <td>Total</td>
        <td>${list.length} SKUs</td>
        <td class="num">${fmtVal(totVts)}</td>
        <td class="num">${fmtNum(totStk)}</td>
      </tr></tfoot></table>`;
      wrap.innerHTML = html;

      wrap.querySelectorAll("th[data-sort]").forEach((th) => {
        th.addEventListener("click", () => {
          const k = th.dataset.sort;
          if (state.tablaSort.key === k) {
            state.tablaSort.dir = state.tablaSort.dir === "asc" ? "desc" : "asc";
          } else {
            state.tablaSort = { key: k, dir: k === "vts" || k === "stock" ? "desc" : "asc" };
          }
          renderTabla();
        });
      });
    }

    state.exports.tabla_vts_stock = {
      sheetName: "Ventas vs Stock",
      fileName: `Tabla_Ventas_Stock_${meta.currentYear}_${state.unidad}`,
      rows: list.map((x) => ({
        co_art: x.sku,
        "PRODUCTO NEW": x.pnew,
        [`VTS ${meta.currentYear} (${state.unidad})`]: round2(x.vts),
        STOCK: round2(x.stock)
      }))
    };
  }

  // ==================== EXPORTACIÓN REAL A EXCEL (.xlsx) ====================
  function exportVisualToExcel(exportKey) {
    const cfg = state.exports[exportKey];
    if (!cfg || !cfg.rows || cfg.rows.length === 0) {
      alert("No hay datos para exportar con los filtros actuales.");
      return;
    }
    if (typeof XLSX === "undefined") {
      alert("No se pudo cargar la librería de Excel. Verifica tu conexión a internet.");
      return;
    }
    const ws = XLSX.utils.json_to_sheet(cfg.rows);
    // Auto-ajustar ancho de columnas
    const keys = Object.keys(cfg.rows[0]);
    ws["!cols"] = keys.map((k) => {
      const maxLen = Math.max(
        k.length,
        ...cfg.rows.slice(0, 500).map((r) => String(r[k] ?? "").length)
      );
      return { wch: Math.min(Math.max(maxLen + 3, 12), 48) };
    });

    const wb = XLSX.utils.book_new();
    XLSX.utils.book_append_sheet(wb, ws, cfg.sheetName.slice(0, 31));
    const dateStamp = state.data?.meta?.asOfDate || new Date().toISOString().slice(0, 10);
    XLSX.writeFile(wb, `${cfg.fileName}_${dateStamp}.xlsx`);
  }

  // ==================== HELPERS Y EVENTOS UI ====================
  function clearMarcas() {
    state.selectedMarcas.clear();
    document.querySelectorAll("#marca-list input[type=checkbox]").forEach((cb) => (cb.checked = false));
    updateMarcaBtnText();
    renderAll();
  }

  function syncMultiSelect(id, set) {
    const sel = document.getElementById(id);
    Array.from(sel.options).forEach((o) => {
      o.selected = set.has(id === "filter-mes" ? Number(o.value) : o.value);
    });
  }

  function resetAllFilters() {
    state.selectedMarcas.clear();
    state.selectedMeses.clear();
    state.selectedCanales.clear();
    state.selectedSucursales.clear();
    state.productoQuery = "";
    state.crossMes = null;
    state.crossCanal = null;
    state.crossMarca = null;
    state.crossProducto = null;
    state.crossSku = null;

    document.querySelectorAll("#marca-list input[type=checkbox]").forEach((cb) => (cb.checked = false));
    syncMultiSelect("filter-mes", state.selectedMeses);
    syncMultiSelect("filter-canal", state.selectedCanales);
    syncMultiSelect("filter-sucursal", state.selectedSucursales);
    document.getElementById("filter-producto-search").value = "";
    updateMarcaBtnText();
    renderAll();
  }

  function round2(n) {
    return Math.round((Number(n) || 0) * 100) / 100;
  }

  function capitalize(str) {
    return str ? str.charAt(0).toUpperCase() + str.slice(1) : "";
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // ==================== REGISTRO DE EVENTOS DOM ====================
  document.addEventListener("DOMContentLoaded", () => {
    // Login
    document.getElementById("login-form").addEventListener("submit", handleLogin);
    document.getElementById("toggle-pass").addEventListener("click", () => {
      const inp = document.getElementById("login-pass");
      inp.type = inp.type === "password" ? "text" : "password";
    });
    document.getElementById("btn-logout").addEventListener("click", logout);

    // Pestañas de páginas
    document.querySelectorAll(".page-tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        const p = tab.dataset.page;
        state.currentPage = p;
        document.getElementById("page-title").textContent = p;
        document.querySelectorAll(".page-tab").forEach((t) => t.classList.toggle("active", t.dataset.page === p));
        document.querySelectorAll(".dashboard-page").forEach((el) => el.classList.add("hidden"));
        document.getElementById(`page-${p}`).classList.remove("hidden");
        renderAll();
      });
    });

    // Slicer UNIDAD
    document.querySelectorAll(".unidad-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.unidad = btn.dataset.unidad;
        document.querySelectorAll(".unidad-btn").forEach((b) => b.classList.toggle("active", b.dataset.unidad === state.unidad));
        renderAll();
      });
    });

    // Dropdown MARCA
    const marcaMenu = document.getElementById("marca-menu");
    document.getElementById("marca-btn").addEventListener("click", (e) => {
      e.stopPropagation();
      marcaMenu.classList.toggle("hidden");
    });
    document.addEventListener("click", (e) => {
      if (!document.getElementById("marca-dropdown").contains(e.target)) {
        marcaMenu.classList.add("hidden");
      }
    });
    document.getElementById("marca-search").addEventListener("input", (e) => {
      const q = e.target.value.toLowerCase();
      document.querySelectorAll("#marca-list .dropdown-item").forEach((el) => {
        el.classList.toggle("hidden", !el.dataset.name.includes(q));
      });
    });
    document.getElementById("marca-select-all").addEventListener("click", () => {
      document.querySelectorAll("#marca-list .dropdown-item:not(.hidden) input").forEach((cb) => {
        cb.checked = true;
        state.selectedMarcas.add(cb.value);
      });
      updateMarcaBtnText();
      renderAll();
    });
    document.getElementById("marca-clear").addEventListener("click", clearMarcas);

    // Panel de filtros adicionales
    const drawer = document.getElementById("filter-drawer");
    document.getElementById("btn-more-filters").addEventListener("click", () => drawer.classList.toggle("hidden"));
    document.getElementById("drawer-close-btn").addEventListener("click", () => drawer.classList.add("hidden"));
    document.getElementById("drawer-clear-btn").addEventListener("click", () => {
      state.selectedMeses.clear();
      state.selectedCanales.clear();
      state.selectedSucursales.clear();
      state.productoQuery = "";
      syncMultiSelect("filter-mes", state.selectedMeses);
      syncMultiSelect("filter-canal", state.selectedCanales);
      syncMultiSelect("filter-sucursal", state.selectedSucursales);
      document.getElementById("filter-producto-search").value = "";
      renderAll();
    });
    document.getElementById("btn-reset-all").addEventListener("click", resetAllFilters);

    document.getElementById("filter-mes").addEventListener("change", (e) => {
      state.selectedMeses = new Set(Array.from(e.target.selectedOptions).map((o) => Number(o.value)));
      renderAll();
    });
    document.getElementById("filter-canal").addEventListener("change", (e) => {
      state.selectedCanales = new Set(Array.from(e.target.selectedOptions).map((o) => o.value));
      renderAll();
    });
    document.getElementById("filter-sucursal").addEventListener("change", (e) => {
      state.selectedSucursales = new Set(Array.from(e.target.selectedOptions).map((o) => o.value));
      renderAll();
    });
    document.getElementById("filter-producto-search").addEventListener("input", (e) => {
      state.productoQuery = e.target.value;
      renderAll();
    });

    // Toggles de gráficos/tablas
    document.querySelectorAll("#drill-marcas-toggle .mini-toggle-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.resumenBarLevel = btn.dataset.level;
        document.querySelectorAll("#drill-marcas-toggle .mini-toggle-btn").forEach((b) => b.classList.toggle("active", b === btn));
        renderResumen();
      });
    });

    document.getElementById("btn-expand-marcas").addEventListener("click", (e) => {
      state.allMarcasExpanded = !state.allMarcasExpanded;
      if (!state.allMarcasExpanded) state.expandedMarcas.clear();
      e.target.textContent = state.allMarcasExpanded ? "Contraer" : "Expandir";
      renderDetalle();
    });

    document.querySelectorAll("#detalle-cols-toggle .mini-toggle-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.detalleCanalColMode = btn.dataset.mode;
        document.querySelectorAll("#detalle-cols-toggle .mini-toggle-btn").forEach((b) => b.classList.toggle("active", b === btn));
        renderDetalle();
      });
    });

    // Buscadores inline
    document.getElementById("search-detalle-canal").addEventListener("input", (e) => {
      state.searchDetalleCanal = e.target.value;
      renderDetalle();
    });
    document.getElementById("search-detalle-inv").addEventListener("input", (e) => {
      state.searchDetalleInv = e.target.value;
      renderDetalle();
    });
    document.getElementById("search-tabla-main").addEventListener("input", (e) => {
      state.searchTablaMain = e.target.value;
      renderTabla();
    });

    // Botones de exportación a Excel
    document.querySelectorAll(".btn-excel").forEach((btn) => {
      btn.addEventListener("click", () => exportVisualToExcel(btn.dataset.export));
    });
  });
})();
