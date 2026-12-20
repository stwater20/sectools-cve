# SecTools CVE Radar

[![已遭利用漏洞情報｜CVE Radar · SecTools.tw](./share.png)](https://cve.sectools.tw/)

[線上使用](https://cve.sectools.tw/) · 繁體中文的 **CISA 已遭利用漏洞目錄**，適合由維護清單快速排定修補順序。修補清單涵蓋 KEV。另可交叉查詢台灣資安院與 NVD 近期公告，未收錄的漏洞仍可能有風險。

## 查詢其他漏洞公告

「台灣警訊」以[國家資通安全研究院 RSS](https://www.nics.nat.gov.tw/rss_service/) 公告標題中明列的 CVE 編號去重，每個編號取最新警訊，未列出編號的公告不納入比對。「近期 CVE」取 [NVD Recent 2.0](https://nvd.nist.gov/vuln/data-feeds) 約八天的資料，剔除撤回紀錄。WordPress 快捷鍵按該來源的英文說明篩選，涵蓋可能相關的外掛和佈景主題，實際影響請查原廠。點選編號能核對各來源，並分享單筆連結。公告隨來源視窗變動，無法作為歷史全集。

批次比對會拆成已列入 KEV、僅其他公告收錄、目前未收錄三組。追蹤和修補進度只適用於 KEV。完整 CVE 授權與出處見 [NOTICE](data/NOTICE.txt)。CVE © 1999–2026 The MITRE Corporation.

## 先試一份清單

1. 選擇「批次比對 CVE」，貼上含 CVE 編號的純文字，或按「填入範例」。系統會在本機擷取、去重並分開顯示未收錄的項目。
2. 檢視命中的漏洞，依廠商、嚴重度、EPSS 和勒索軟體關聯交叉篩選。用 `/` 快速搜尋，例如 `Apache CVE-2021` 或 `目錄穿越`。
3. 點選列或 CVE 編號查看評分版本、CWE、收錄日、美國聯邦民政機關修補期限與原始資料。可分享單筆連結，例如 [CVE-2021-44228](https://cve.sectools.tw/#CVE-2021-44228)。
4. 點星號追蹤單筆，也可在追蹤設定勾選廠商。依實際修補進度標記已處理。CSV 會匯出當下條件命中的**所有頁面**，包括本機狀態，轉交前請先檢視。
5. 點選 30 天或 90 天趨勢中的直條，只看當天新增的項目。觀察期間截至資料同步日，收錄日與公告日可能不同。

免帳號，查詢程式與字型都在本機執行或載入。Cloudflare 代理可能另外加入流量統計腳本。頁面載入一次公開的 JSON 快照，後續比對不傳送輸入內容。瀏覽器使用 localStorage 保存常用篩選（含搜尋詞）、追蹤與處理狀態，關閉瀏覽器儲存時只能在當前分頁使用。外部參考連結會前往各自的原始網站。

## 常用篩選與修補順序

參考 [OpenCVE Views](https://docs.opencve.io/guides/views/) 的篩選重用方式，「常用篩選」可以命名並儲存 10 組條件，日期依儲存當下的日曆日期固定。批次比對不能存入常用篩選。選擇「修補優先序」會將尚未處理的漏洞列在前面，再依已知勒索關聯、EPSS、CVSS、收錄時間排序。請另行確認產品版本、服務暴露程度和業務影響。圖表比較前後兩段相同天數的收錄量，三條比例尺的分母均為完整目錄筆數。

## 設計取捨

| 對照產品 | 參考功能 | 這裡的設計 |
| --- | --- | --- |
| [CISA KEV](https://github.com/cisagov/kev-data) | 官方收錄日、勒索軟體關聯、CSV 和 JSON | 整合 CVSS 與 EPSS，提供繁中分類、趨勢選日與多筆比對 |
| [OpenCVE](https://docs.opencve.io/guides/advanced_search/) | 供應商、CWE、CVSS 與 EPSS 進階搜尋 | 用可組合篩選器、瀏覽器追蹤和分享連結取代查詢語法，所有本機清單都不需登入 |

本服務著重 KEV 個人工作清單。若需要所有 CVE、跨裝置同步、企業權限、Slack 或郵件通知，應另用完整管理平台。

## 來源與限制

* [CISA KEV 資料鏡像](https://github.com/cisagov/kev-data) 為唯一收錄依據。勒索關聯「未知」不等於沒有關聯。中文類型依 CWE 與原始標題整理，可能未涵蓋所有弱點面向。
* [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities) 提供基本評分。依序選 CVSS v4.0、v3.1、v3.0，同版 Primary 優先。比較不同版本時請另行核對向量與情境。**This product uses the NVD API but is not endorsed or certified by the NVD.**
* [FIRST EPSS](https://www.first.org/epss/using-epss) 為未來 30 天觀察到利用行為的機率，CSV 保留 0 到 1 的原始比例。低機率不會抵消已有的實際利用證據。實際受影響範圍應查原廠版本與部署情境。
* 缺少分數時顯示「—」，不當作零分。主站頁面提供來源和 UTC 日期，更新失敗時保留前次資料；逾四天的快照會出現提示。

## 開發與維護

全站以原生 HTML、CSS、JavaScript 建置，資料工具使用 Python 3.9 以上標準函式庫。如系統 Python 不支援來源要求的 TLS 版本，改用系統 curl 驗證 HTTPS。測試建議 Node.js 22 以上。

```sh
python3 -m http.server --bind 127.0.0.1 8080
```

以瀏覽器開啟 http://127.0.0.1:8080/ ，避免使用 file URL。直接開啟 HTML 時瀏覽器可能拒絕載入 JSON。

```sh
python3 -B scripts/refresh.py
python3 -B -m unittest discover -s tests
node --check app.js
node --test tests/*.test.js
```

`.github/workflows/refresh.yml` 每天 UTC 16:43 排程，亦可手動觸發。資料更新會驗證日期、欄位、編號唯一性、分數範圍、覆蓋率及異常縮減，通過才以原子替換寫入 `data/kev.json`。每日同時比對 NVD Recent 的官方檔案大小及 SHA-256、驗證資安院原文網址與公告日期，結果寫入 `data/alerts.json`。補充來源失敗時個別沿用上次成功的快照並標示延遲。若 NVD 回傳多頁，程式會間隔七秒取下一頁。只有異動時才提交並觸發 `pages.yml`。工作流需 GitHub Actions 可寫入 main 並觸發 Pages，請留意失敗通知及公開 repo 長期無活動的排程停用狀態。無需 AWS 憑證或資料庫。
