# 🛡️ ModShield: Coordinated Brigade Detection for Reddit

**ModShield** is an enterprise-grade Threat Intelligence Platform built on Reddit's Devvit architecture. It protects subreddits from coordinated brigading—where multiple malicious actors or botnets flood the same post with reports to trigger automated removals. 

By grouping reports across users and applying mathematical risk scoring, ModShield transitions moderation from reactive manual review to proactive threat defense.

---

## ⚡ The Problem
Subreddits are vulnerable to weaponized reporting. When a post is targeted by a brigade, moderators are flooded with identical reports. Without cross-report context, it's impossible to tell the difference between organic community concern and a coordinated attack until the damage is already done.

## 🎯 The Solution
ModShield intercepts every report in real-time, stores the data in Devvit's Redis cache, and evaluates the cluster based on **Attack Velocity** and **Reason Similarity**. It generates a definitive **Brigade Risk Score (0-100)** and flags high-confidence attacks on an Enterprise SOC-style dashboard.

---

## 🧠 Core Intelligence Engine

* **Real-Time Report Interception:** Hooks natively into `onPostReport` and `onCommentReport` triggers.
* **Attack Velocity Analysis:** Tracks precise timestamps to calculate reporting speed (e.g., "5 reports in 14 seconds").
* **Reason Similarity Matching:** Scans and compares report reason text to identify botnet copy-paste behaviors (e.g., "100% identical report reasons").
* **Brigade Risk Score:** A dynamically calculated 0-100 threat score categorized into actionable tiers:
  * 🔴 **HIGH RISK (75–100):** High confidence brigade.
  * 🟠 **MEDIUM RISK (50–74):** Possible coordinated attack.
  * 🟡 **LOW RISK (25–49):** Monitor closely.
  * 🟢 **LIKELY LEGITIMATE (0–24):** Organic user concern.

---

## 🛠️ Key Features

### 📡 Enterprise SOC Dashboard
A comprehensive, centralized UI for moderators to monitor the subreddit's perimeter.
* **Pre-emptive Watch List:** Flags content approaching the report threshold before a full alert fires.
* **Threat Fingerprinting:** Tags alerts with specific cybersecurity identifiers like *Burst reporting*, *Rapid escalation*, or *Duplicate reasons*.
* **Recent Security Events:** A live timestamped feed of all ModShield background actions.

### 🛡️ Proactive Defense
* **7-Day False Positive Lock:** Moderators can mark an alert as a "False Positive." ModShield locks the content ID in Redis for 7 days, silently dropping subsequent redundant reports to prevent mod fatigue.
* **Brigade Wave Detection:** Automatically detects if multiple posts are being attacked simultaneously and displays a critical wave banner.
* **One-Click Remediation:** Instantly remove the targeted post and dismiss the alert, or lock it as a false positive directly from the dashboard.

### 📊 Automated Threat Intelligence
* **Weekly Modmail Reports:** Automatically compiles active threats, false positives prevented, and estimated moderation hours saved into a formatted Modmail every week.
* **Emergency Dispatch:** Any alert hitting a Risk Score ≥ 90 triggers an immediate emergency Modmail to the moderation team.

---

## ⚙️ Technical Stack
* **Framework:** [Reddit Devvit](https://developers.reddit.com/)
* **Language:** TypeScript
* **State Management:** Devvit Redis API
* **UI:** Devvit Blocks / Forms

---

## 🚀 Local Development Setup

1. **Install the Devvit CLI:**
   ```bash
   npm install -g @devvit/cli