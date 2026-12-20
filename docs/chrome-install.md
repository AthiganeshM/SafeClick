# Installing the SafeClick Chrome Extension (Developer Mode)

No Node build step is needed — the extension is ready to load straight into Google Chrome.

## Steps

1. Open **Google Chrome** and go to `chrome://extensions`
2. Turn **ON** the **Developer mode** toggle (top-right corner).
3. Click **Load unpacked** (top-left).
4. Select this exact folder:
   ```text
   /Users/ag/.gemini/antigravity/scratch/SafeClick/extension
   ```
5. Click the puzzle-piece Extensions icon in Chrome's toolbar and **pin SafeClick**.

## How to Use It

- **Automatic tab scan:** Click the SafeClick icon on any webpage (for example, Gmail) — it automatically checks the active tab and shows `Official Domain`, `Unknown Site`, `Suspected Risk`, or threat status.
- **Toolbar badge:** `OK` (green) = official domain, `?` (blue) = caution info, `!` (amber/red) = suspected or confirmed threat.
- **Redirect guard:** When you toggle **Warn on risky redirects** on (enabled by default), unexpected cross-domain redirects to suspicious sites pause and open SafeClick's warning page with **Go Back to Safety** and **Continue Anyway (5 min)**.
- **Works online and offline:**
  - When the FastAPI backend is running on `http://127.0.0.1:8000`, SafeClick uses the live database and syncs DNR block rules for `verified`/`confirmed` threats.
  - If the backend is stopped, the badge shows `● Offline Mode` and local checks (`lib/domain_utils.js` + `data/trusted_snapshot.json`) keep working.

## Permissions Used (Least-Privilege)

- `storage`, `activeTab`, `tabs`, `webNavigation`, `declarativeNetRequest`
- Host access limited to `http://127.0.0.1:8000/*` and `http://localhost:8000/*`
- **Not requested:** `history`, `cookies`, `bookmarks`, `management`, `clipboardRead`, or `<all_urls>`
