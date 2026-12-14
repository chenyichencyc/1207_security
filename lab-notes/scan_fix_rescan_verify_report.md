# 台灣天氣 GIS 儀表板 — 靜態原始碼安全分析與修補報告（Scan → Fix → Rescan → Verify）

- **原始分析目標**：[https://0921-weather.vercel.app](https://0921-weather.vercel.app)（原始碼：`https://github.com/chenyichencyc/0921_Weather` `main` 分支，全程未修改）
- **修補與驗證分支**：[https://github.com/chenyichencyc/1207_security/tree/hw3-security-lab](https://github.com/chenyichencyc/1207_security/tree/hw3-security-lab)
- **獨立安全修補版目錄**：`patched-web/`（獨立運行與部署，未動到原網頁與原資料庫）
- **獨立教學驗證模組**：`security_lab/validator.py`、`security_lab/test_validator.py`
- **報告日期**：2026-12-14

---

## 1. 審查方法與作業流程（Scan → Fix → Rescan → Verify）

本報告依循安全開發生命週期之 **Scan → Fix → Rescan → Verify** 四階段流程執行：

| 階段 | 執行目標 | 本專案實作內容 |
| :--- | :--- | :--- |
| **1. Scan（靜態掃描）** | 盤點原始網頁程式碼、API 路由、資料庫連線與設定檔的潛在漏洞 | 針對 `0921-weather.vercel.app` 對應原始碼（`app/`、`components/`、`lib/`、`next.config.ts`、`streamlit_app.py`、`scripts/`）進行靜態原始碼審查（SAST），識別出 8 項風險項目（`VULN-01`～`VULN-08`）。 |
| **2. Fix（防禦修補）** | 在不更動原網頁與正式資料庫的前提下實施修補 | 於獨立目錄 `patched-web/` 建置安全強化版 Next.js 網頁，並於 `security_lab/` 建立獨立防禦驗證模組與單元測試。 |
| **3. Rescan（修補後複檢）** | 重新檢查修補後程式碼與回應標頭是否仍存在原弱點 | 逐項對照 `patched-web/` 之 DOM 操作、TLS 設定、白名單檢核、CSP 與日誌遮罩實作，確認原弱點已消除。 |
| **4. Verify（驗證與改善）** | 透過自動化單元測試與實機端點驗證修補有效性 | 執行 Python `unittest`（10 項通過）、TypeScript 型別檢查、Node 安全單元測試（5 項通過）與本地 HTTP 端點輸入驗證實測（`200` / `400` / 安全標頭），並規劃長期改善路線。 |

---

## 2. 階段一：Scan — 原專案（0921-weather.vercel.app）靜態原始碼分析

### 2.1 正面安全設計盤點（掃描確認無此類漏洞）
1. **SQL Injection 防護良好**：`lib/database.ts`（第 147–176、196–230、245–320 行）所有 PostgreSQL（`$1`～`$10`）與 SQLite（`?`）查詢均採參數化查詢，未發現字串拼接 SQL 語句。
2. **Supabase RLS 已啟用**：`scripts/init_supabase.sql`（第 31–38 行）已執行 `ALTER TABLE forecasts ENABLE ROW LEVEL SECURITY;` 並刪除所有 `public` / `anon` 開放原則，阻擋未經授權的匿名 REST API 讀寫。

### 2.2 發現之資安弱點與風險清單

| 編號 | 弱點 / 風險名稱 | 嚴重度 | 原專案影響位置 | 成因與風險說明 |
| :--- | :--- | :---: | :--- | :--- |
| **VULN-01** | 地圖 Tooltip / Popup 未跳脫 HTML（DOM XSS 風險） | **High** | `components/TaiwanMap.tsx` (L103–152)<br>`streamlit_app.py` (L312–345) | 使用樣板字串直接拼接 `cityName`、`timeText`、`weatherDescription` 等欄位並傳入 `layer.bindTooltip(...)` 與 `layer.bindPopup(...)`（及 Folium HTML properties）。若上游 API、資料庫快取或 GeoJSON 遭竄改，瀏覽器會直接執行注入之 HTML/腳本。 |
| **VULN-02** | PostgreSQL 連線關閉 TLS 憑證驗證 | **High** | `lib/database.ts` (L29–38) | 設定 `ssl: DATABASE_URL.includes("localhost") ? false : { rejectUnauthorized: false }`。一來 `rejectUnauthorized: false` 使遠端連線不驗證伺服器憑證鏈，暴露於中間人攻擊（MitM）；二來 `.includes("localhost")` 子字串比對容易被包含 `localhost` 字樣之遠端域名或參數繞過而完全停用 SSL。 |
| **VULN-03** | API 缺少 `city` 白名單與真實曆法日期驗證 | **Medium** | `app/api/weather/route.ts` (L12, L58–71, L116, L132, L159–169) | `DATE_REGEX` 僅檢查 `YYYY-MM-DD` 數字格式，無法攔截 `2026-02-30` 或 `2026-99-99` 等無效日期；`city` 僅檢查 `.trim()` 非空，無長度上限也未比對 22 縣市白名單。任意字串皆可繞過快取觸發 DB Fallback 查詢，並在 404 JSON 回應中直接反射輸入值。 |
| **VULN-04** | 缺少 HTTP 安全標頭與 CSP | **Medium** | `next.config.ts` (L1–7)<br>`app/layout.tsx` | `nextConfig` 為空物件，未設定 `Content-Security-Policy`、`X-Frame-Options`、`X-Content-Type-Options`、`Referrer-Policy`、`Permissions-Policy` 與 `Strict-Transport-Security`，無法在瀏覽器層提供縱深防禦（XSS / Clickjacking / MIME Sniffing）。 |
| **VULN-05** | 公開 API 缺少速率限制與並發保護 | **Medium** | `app/api/weather/route.ts` (L15–108)<br>`lib/database.ts` (L34) | `GET /api/weather` 缺少請求速率限制與 `Cache-Control` HTTP 快取標頭；`cwaCache` 僅存在於單一執行個體記憶體，冷啟動或多執行個體高並發時會重複觸發 CWA API 請求（每次最長 8s + 5s）及 DB Upsert（`pgPool` `max: 5`），存在上游配額與連線池耗盡風險。 |
| **VULN-06** | 錯誤日誌未統一遮罩憑證與 URL 傳遞 Key | **Low–Medium** | `lib/cwa.ts` (L294, L314, L318)<br>`app/api/weather/route.ts` (L105)<br>`scripts/inspect-cwa.mjs` (L21) | API Key 透過 `?Authorization=...` URL 查詢參數傳遞，且 `lib/cwa.ts` 與 `route.ts` 直接紀錄 `(err as Error).message`，未如 `scripts/refresh_sqlite.py` 遮罩 `Authorization=` 字串，若底層網路錯誤帶出完整 URL 將導致憑證寫入日誌。 |
| **VULN-07** | RLS 驗證腳本優先讀取高權限金鑰 | **Low–Medium** | `scripts/verify_rls.py` (L13, L54–55) | 腳本目的為驗證匿名存取是否被 RLS 阻擋，但第 13 行寫為 `SUPABASE_SERVICE_ROLE_KEY or SUPABASE_ANON_KEY`。由於 `service_role` 預設繞過 RLS，當 `.env` 存在該金鑰時將誤測成管理員權限而無法真實檢驗匿名封鎖效果。 |
| **VULN-08** | 程式碼與環境衛生問題 | **Info / Low** | `components/TemperatureCards.tsx` (L1)<br>`data.db` | `TemperatureCards.tsx` 第 1 行誤植 `"useContent";`（非有效 React `"use client";` 指令）；根目錄 `data.db` 符號連結指向不存在之 `(hw)L03_weather/data/weather.db` 路徑。 |

---

## 3. 階段二：Fix — 漏洞修補實作說明

在不改動原本網頁與正式資料庫的前提下，於 `patched-web/` 與 `security_lab/` 實施下列修補：

| 弱點編號 | 修補檔案與模組 | 具體修補作為 |
| :--- | :--- | :--- |
| **VULN-01** | `patched-web/components/TaiwanMap.tsx`<br>`security_lab/validator.py` | 1. 在 `TaiwanMap.tsx` 移除 HTML 樣板字串拼接，改寫 `buildTooltipElement()` 與 `buildPopupElement()`，全面使用 `document.createElement()` 與 `textContent` 建立 DOM 節點傳入 `bindTooltip` / `bindPopup`。<br>2. 在 `security_lab/validator.py` 提供 `escape_html_text()`（`html.escape(..., quote=True)`）供 Python / Folium 模板使用。 |
| **VULN-02** | `patched-web/lib/security.ts`<br>`patched-web/lib/database.ts`<br>`security_lab/validator.py` | 1. 實作 `resolvePgSslConfig()`，使用 `new URL(databaseUrl)` 精確解析 `hostname`，僅 `localhost`、`127.0.0.1`、`::1` 於非正式環境且明確設定時可免 SSL；所有遠端連線一律強制 `{ rejectUnauthorized: true }`，並阻擋 `sslmode=disable/allow/prefer`。<br>2. 本機 SQLite 僅讀取或寫入 `patched-web/data/weather.db`，不更動原專案 `../data/weather.db`。 |
| **VULN-03** | `patched-web/lib/security.ts`<br>`patched-web/app/api/weather/route.ts` | 1. 實作 `normalizeAndValidateCity()`：長度上限 16 字元、「台/臺」與「桃園縣→桃園市」正規化後，嚴格比對 `TAIWAN_CITIES` 22 縣市白名單。<br>2. 實作 `isValidCalendarDate()`：以 `Date.UTC` 驗證真實曆法日期，拒絕如 `2026-02-30` 之無效日期。<br>3. 無效參數直接回傳 HTTP `400` 固定訊息，不反射原始輸入、不穿透至資料庫。 |
| **VULN-04** | `patched-web/next.config.ts` | 加入 `headers()` 回傳：`Content-Security-Policy`（正式環境 `script-src 'self' 'unsafe-inline'`、限制 `img-src` 僅允許 `'self' data: blob: https://*.tile.openstreetmap.org`、`object-src 'none'`、`frame-ancestors 'none'`；開發模式僅在 `NODE_ENV !== "production"` 放行 `'unsafe-eval'` 與 `ws: wss:` 供 Next.js 水合與 HMR 使用）、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: strict-origin-when-cross-origin`、`Permissions-Policy`，以及正式環境 `Strict-Transport-Security`。 |
| **VULN-05** | `patched-web/lib/security.ts`<br>`patched-web/app/api/weather/route.ts` | 1. 實作有界限的每 IP 固定視窗速率限制器 `checkRateLimit()`（預設每分鐘 60 次，上限 2000 個 bucket 防記憶體膨脹），超限回傳 HTTP `429` 與 `Retry-After`。<br>2. 加入 `inFlightCwaFetch` 並發去重鎖，多個同時 cache miss 的請求共用同一筆上游 CWA 呼叫。<br>3. 回應加上 `Cache-Control: public, s-maxage=300, stale-while-revalidate=60` 與 `X-RateLimit-Remaining`。 |
| **VULN-06** | `patched-web/lib/security.ts`<br>`patched-web/lib/cwa.ts`<br>`patched-web/lib/database.ts`<br>`patched-web/app/api/weather/route.ts` | 實作 `redactSecrets()` 統一遮罩 `Authorization=` 查詢參數與 `postgres(ql)://user:pass@` 連線密碼，套用於 CWA 抓取、DB 連線與 Fallback 錯誤日誌。 |
| **VULN-08** | `patched-web/components/TemperatureCards.tsx` | 第 1 行修正為有效之 `"use client";` 指令。 |

---

## 4. 階段三：Rescan — 修補後複檢對照

針對 `patched-web/` 進行原始碼複檢與 HTTP 標頭檢視結果如下：

| 檢查項目 | 原版 (`0921-weather.vercel.app`) | 修補版 (`patched-web/`) | 複檢狀態 |
| :--- | :--- | :--- | :---: |
| **VULN-01 DOM XSS** | 字串拼接 HTML 傳入 `bindTooltip` / `bindPopup` | 全面改用 `document.createElement` + `textContent` | **已消除** |
| **VULN-02 TLS 憑證驗證** | `rejectUnauthorized: false` + `.includes("localhost")` | `new URL()` 嚴格 loopback 判斷 + 遠端 `rejectUnauthorized: true` | **已消除** |
| **VULN-03 輸入白名單與日期** | 僅正則與非空檢查；反射任意 `city` | 22 縣市白名單 + `Date.UTC` 曆法檢查 + 固定 400 錯誤訊息 | **已消除** |
| **VULN-04 HTTP 安全標頭 / CSP** | 無自訂安全標頭 | 完整配置 CSP、X-Frame-Options、nosniff、Referrer/Permissions-Policy、HSTS | **已消除** |
| **VULN-05 速率限制與快取保護** | 無 Rate Limit、無併發去重、無 Cache-Control | 60 req/min 速率限制（429）+ `inFlightCwaFetch` 去重 + `s-maxage=300` | **已消除** |
| **VULN-06 錯誤日誌憑證遮罩** | `cwa.ts` / `route.ts` 未遮罩 `Authorization=` | 全數經過 `redactSecrets()` 遮罩 API Key 與 DB 密碼 | **已消除** |
| **VULN-07 RLS 驗證腳本（原 `scripts/`）** | 優先使用 `SERVICE_ROLE_KEY` | 保留原檔未動（已列於後續改善清單待上游修正） | **待上游修補** |
| **VULN-08 `"use client"` 與 `data.db`** | `"useContent";` 誤植 | `patched-web` 已修正為 `"use client";`；原 `data.db` 留待上游清理 | **網頁已修正** |

---

## 5. 階段四：Verify — 自動化測試與實機驗證結果

以下為本次在分支 `hw3-security-lab` 實際執行並觀測到通過的驗證紀錄：

1. **Python 獨立防禦模組測試**（`python3 -m unittest -v security_lab.test_validator`）：
   - **結果**：**10 / 10 全部通過**（`Ran 10 tests in 0.000s`, `OK`）。
   - **涵蓋項目**：22 縣市白名單與「台/臺」正規化、無效/超長/異常字串拒收、真實曆法日期驗證（含閏年與拒絕 `2026-02-30`）、查詢參數互斥性、HTML 跳脫字元測試、PostgreSQL DSN `localhost` 子字串欺騙防護、日誌憑證遮罩。
2. **TypeScript 嚴格型別檢查**（`tsc -p patched-web/tsconfig.json --noEmit`）：
   - **結果**：**通過**（Exit code `0`，無任何型別錯誤）。
3. **Node 安全邏輯單元測試**（`patched-web/tests/security.test.ts` 經 `tsc` 編譯後以 `node --test` 執行）：
   - **結果**：**5 / 5 全部通過**（`pass 5, fail 0`）。
4. **本地執行時期端點與安全標頭實測**（`http://localhost:3001`）：
   - `GET /api/health` → **HTTP 200**，回應 `{"status":"ok","mode":"hardened"}`。
   - `GET /api/weather?date=2026-02-30` → **HTTP 400**（成功攔截無效曆法日期）。
   - `GET /api/weather?city=UnknownCity` → **HTTP 400**（成功攔截非 22 縣市白名單輸入）。
   - `GET /api/weather?city=臺北市` → **HTTP 200**，回應 `source: "cwa"`、`count: 15`，並確認回應標頭包含 `Content-Security-Policy`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy`、`Permissions-Policy`、`cache-control: public, s-maxage=300, stale-while-revalidate=60` 及 `x-ratelimit-remaining: 59`。
5. **限制與誠實揭露**：
   - 於本機 OneDrive 同步目錄（`OneDrive-個人`）執行 `next build` 時，因雲端檔案系統寫入鎖定發生 `ETIMEDOUT: connection timed out, write` 錯誤；建議將 `patched-web` 部署至 Vercel（設定 Root Directory 為 `patched-web`）進行雲端 Production Build。

---

## 6. 後續持續改善建議（How to Improve）

若未來要將專案進一步提升至企業級生產環境防護水準，建議依優先順序推動以下改善：

1. **導入分散式 Rate Limiting 與跨執行個體快取（高優先）**
   - 目前 `patched-web/lib/security.ts` 的 `rateBuckets` 與 `cwaCache` 仍屬單一 Serverless instance 記憶體狀態；於 Vercel 多實例擴展時，建議整合 **Upstash Redis / Vercel KV** 實作跨實例一致的速率限制與預報快取。
2. **升級為 Nonce-based CSP（中高優先）**
   - 目前正式環境 CSP 仍包含 `'unsafe-inline'` 以相容 Next.js 預設內嵌腳本與樣式；建議後續透過 Next.js `middleware.ts` 為每次請求動態生成一次性 `nonce`，逐步移除 `script-src` 中的 `'unsafe-inline'`。
3. **修補上游輔助腳本與 Streamlit 課程版（中優先）**
   - 將 `security_lab/validator.py` 的 `escape_html_text()` 整合回 `streamlit_app.py`（第 312–345 行 Folium Popup/Tooltip）。
   - 修正 `scripts/verify_rls.py`（第 13 行），明確區分 `SUPABASE_ANON_KEY` 匿名阻擋驗證與 `SERVICE_ROLE_KEY` 管理測試，避免誤判 RLS 成效；並清理失效的根目錄 `data.db` 符號連結。
4. **建立 CI/CD 自動化相依套件與 SAST 掃描（中優先）**
   - 在 GitHub Actions 加入 `npm audit --audit-level=high`、`pip-audit`、TypeScript 型別檢查與本專案安全測試，確保 `next`、`react`、`pg`、`leaflet` 等套件升級時持續追蹤已知 CVE。
5. **資料庫最小權限分離（中優先）**
   - Next.js 公開 API 路由若僅需讀取快取，建議為雲端 PostgreSQL 建立僅具備有限資料表權限之專用應用程式帳號，而非直接使用具管理權限之 `postgres` 帳號連線。
