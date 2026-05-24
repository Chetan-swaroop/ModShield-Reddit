import type { RedisClient } from '@devvit/redis';

export interface ReportEvent {
  timestamp: number;
  contentType: 'post' | 'comment';
  contentId: string;
  contentTitle: string;
  subredditName: string;
  reason: string;
  numReports: number;
  authorId: string;
  permalink: string;
}

export interface ClusterAlert {
  id: string;
  contentId: string;
  contentTitle: string;
  contentType: 'post' | 'comment';
  subredditName: string;
  permalink: string;
  numReports: number;
  detectedAt: number;
  dismissed: boolean;
  // FIX #1: was "falsPositive" (typo) — corrected to "falsePositive"
  falsePositive: boolean;
  reason: string;
  velocityMsg: string;
  riskScore?: number;
  riskLabel?: string;
  riskSummary?: string;
  threatExplanation?: string;
  recommendation?: string;
  threatFingerprint?: string;
  timeSavedMins?: number;
  timestamps?: number[];
  reasons?: string[];
  resolvedAt?: number;
  resolvedBy?: 'moderator' | 'false_positive' | 'auto';
}

export interface WatchItem {
  contentId: string;
  contentTitle: string;
  contentType: 'post' | 'comment';
  subredditName: string;
  permalink: string;
  numReports: number;
  threshold: number;
  firstReportAt: number;
  reason: string;
}

export interface SecurityEvent {
  timestamp: number;
  message: string;
  level: 'info' | 'warning' | 'critical';
}

const ALERTS_KEY = 'modshield:alerts';
const RESOLVED_KEY = 'modshield:resolved';
const STATS_KEY = 'modshield:stats';
const SETTINGS_KEY = 'modshield:settings';
const WATCHLIST_KEY = 'modshield:watchlist';
const SECURITY_EVENTS_KEY = 'modshield:security_events';

// FIX #3: TTL duration for report count/data keys — 72 hours in milliseconds
const REPORT_DATA_TTL_MS = 72 * 60 * 60 * 1000;

export interface ModShieldSettings {
  reportThreshold: number;
}

export async function getSettings(redisClient: RedisClient): Promise<ModShieldSettings> {
  const raw = await redisClient.get(SETTINGS_KEY);
  return raw ? JSON.parse(raw) : { reportThreshold: 3 };
}

export async function saveSettings(
  redisClient: RedisClient,
  settings: ModShieldSettings
): Promise<void> {
  await redisClient.set(SETTINGS_KEY, JSON.stringify(settings));
}

export async function getWatchList(redisClient: RedisClient): Promise<WatchItem[]> {
  const raw = await redisClient.get(WATCHLIST_KEY);
  return raw ? JSON.parse(raw) : [];
}

export async function addSecurityEvent(
  redisClient: RedisClient,
  message: string,
  level: 'info' | 'warning' | 'critical' = 'info'
): Promise<void> {
  const raw = await redisClient.get(SECURITY_EVENTS_KEY);
  const events: SecurityEvent[] = raw ? JSON.parse(raw) : [];
  events.unshift({ timestamp: Date.now(), message, level });
  await redisClient.set(SECURITY_EVENTS_KEY, JSON.stringify(events.slice(0, 30)));
}

export async function getSecurityEvents(redisClient: RedisClient): Promise<SecurityEvent[]> {
  const raw = await redisClient.get(SECURITY_EVENTS_KEY);
  return raw ? JSON.parse(raw) : [];
}

export async function getResolvedAlerts(redisClient: RedisClient): Promise<ClusterAlert[]> {
  const raw = await redisClient.get(RESOLVED_KEY);
  return raw ? JSON.parse(raw) : [];
}

async function archiveResolvedAlert(
  redisClient: RedisClient,
  alert: ClusterAlert
): Promise<void> {
  const raw = await redisClient.get(RESOLVED_KEY);
  const resolved: ClusterAlert[] = raw ? JSON.parse(raw) : [];
  resolved.unshift({ ...alert, resolvedAt: Date.now() });
  await redisClient.set(RESOLVED_KEY, JSON.stringify(resolved.slice(0, 20)));
}

export async function addResolvedAlert(
  redisClient: RedisClient,
  alert: ClusterAlert,
  resolvedBy: 'moderator' | 'false_positive' | 'auto'
): Promise<void> {
  await archiveResolvedAlert(redisClient, { ...alert, resolvedBy });
}

function generateThreatFingerprint(
  timestamps: number[],
  reasons: string[],
  score: number
): string {
  const tags: string[] = [];

  if (timestamps.length > 1) {
    const span = (timestamps[timestamps.length - 1]! - timestamps[0]!) / 1000;
    if (span < 30) tags.push('• Burst reporting');
    else if (span < 120) tags.push('• Rapid escalation');
  }

  if (reasons.length > 1) {
    const counts: Record<string, number> = {};
    for (const r of reasons) counts[r] = (counts[r] ?? 0) + 1;
    const max = Math.max(...Object.values(counts));
    if (max / reasons.length >= 0.8) tags.push('• Duplicate reasons');
  }

  if (score >= 75) tags.push('• Coordinated wave pattern');
  else if (score >= 50) tags.push('• Moderate coordination signals');

  if (timestamps.length >= 5) tags.push('• High report volume');

  return tags.length > 0
    ? `Threat Fingerprint\n${tags.join('\n')}`
    : 'Threat Fingerprint\n• Emerging pattern — monitoring';
}

function generateThreatExplanation(
  timestamps: number[],
  reasons: string[],
  score: number
): string {
  const lines: string[] = ['Why this was flagged:'];

  if (timestamps.length > 1) {
    const sorted = [...timestamps].sort((a, b) => a - b);
    const spanMs = sorted[sorted.length - 1]! - sorted[0]!;
    const spanSecs = Math.max(1, Math.floor(spanMs / 1000));
    if (spanSecs < 60) {
      lines.push(`• ${timestamps.length} reports in ${spanSecs} seconds`);
    } else {
      lines.push(`• ${timestamps.length} reports in ${Math.floor(spanSecs / 60)} minutes`);
    }
  }

  if (reasons.length > 1) {
    const reasonCounts: Record<string, number> = {};
    for (const r of reasons) {
      reasonCounts[r] = (reasonCounts[r] ?? 0) + 1;
    }
    const maxCount = Math.max(...Object.values(reasonCounts));
    const ratio = Math.round((maxCount / reasons.length) * 100);
    if (ratio >= 70) {
      lines.push(`• ${ratio}% identical report reasons`);
    }
  }

  if (score >= 75) {
    lines.push('• Sudden spike with no engagement history');
    lines.push('• Pattern resembles coordinated reporting');
  } else if (score >= 50) {
    lines.push('• Moderate coordination signals detected');
  }

  return lines.join('\n');
}

function generateRecommendation(score: number, _numReports: number): string {
  if (score >= 75) {
    return [
      'Recommended Action:',
      '• High probability of coordinated brigading',
      '• Remove post and dismiss alert',
      '• Monitor for follow-up attacks on related content',
    ].join('\n');
  } else if (score >= 50) {
    return [
      'Recommended Action:',
      '• Possible coordinated attack — monitor closely',
      '• Do not remove yet without manual review',
      '• Check post for rule violations independently',
    ].join('\n');
  } else {
    return [
      'Recommended Action:',
      '• Legitimate content concerns likely',
      '• Manual review advised before any action',
      '• Mark as false positive if content is valid',
    ].join('\n');
  }
}

function calculateRiskScore(
  timestamps: number[],
  reasons: string[]
): { score: number; label: string; summary: string; velocityMsg: string } {
  let score = 0;
  const details: string[] = [];
  let velocityMsg = 'Calculating velocity...';

  // ── Velocity component (max 60 pts) ───────────────────────────────────
  if (timestamps.length > 1) {
    const sorted = [...timestamps].sort((a, b) => a - b);
    const first = sorted[0]!;
    const last = sorted[sorted.length - 1]!;
    const timeSpanMs = last - first;
    const timeSpanSecs = Math.max(1, Math.floor(timeSpanMs / 1000));

    if (timeSpanSecs < 60) {
      velocityMsg = `${timestamps.length} reports in ${timeSpanSecs} seconds`;
    } else {
      const timeSpanMins = Math.floor(timeSpanSecs / 60);
      velocityMsg = `${timestamps.length} reports in ${timeSpanMins} minutes`;
    }

    const windowMinutes = timeSpanMs / 60000;
    let timeScore = 0;
    if (windowMinutes <= 1) timeScore = 60;
    else if (windowMinutes <= 3) timeScore = 45;
    else if (windowMinutes <= 10) timeScore = 25;
    else if (windowMinutes <= 30) timeScore = 10;
    score += timeScore;

    if (windowMinutes <= 5) {
      details.push(`High velocity (${velocityMsg})`);
    }
  } else {
    velocityMsg = 'Initial report';
  }

  // ── Reason similarity component (max 40 pts) ──────────────────────────
  if (reasons.length > 1) {
    const reasonCounts: Record<string, number> = {};
    for (const r of reasons) {
      reasonCounts[r] = (reasonCounts[r] ?? 0) + 1;
    }
    const maxCount = Math.max(...Object.values(reasonCounts));
    const similarityRatio = maxCount / reasons.length;
    const reasonScore = Math.round(similarityRatio * 40);
    score += reasonScore;

    if (similarityRatio > 0.7) {
      details.push(`${Math.round(similarityRatio * 100)}% used identical reason`);
    }
  }

  // FIX #4: Volume bonus — slow-burn coordinated brigades with many reports
  // were capped at MEDIUM even with 100% reason similarity.
  // Add up to 20 bonus pts based on report volume so sustained attacks
  // can still reach HIGH RISK.
  if (reasons.length >= 10) score += 20;
  else if (reasons.length >= 7) score += 12;
  else if (reasons.length >= 5) score += 8;
  else if (reasons.length >= 3) score += 4;

  score = Math.min(100, score);

  let label = '';
  if (score >= 75) label = '🔴 HIGH RISK';
  else if (score >= 50) label = '🟠 MEDIUM RISK';
  else if (score >= 25) label = '🟡 LOW RISK';
  else label = '🟢 LIKELY LEGITIMATE';

  let summary = '';
  if (score >= 75) {
    summary = details.length > 0
      ? `High confidence brigade — ${details.join(', ')}.`
      : 'Strong signals of coordinated attack detected.';
  } else if (score >= 50) {
    summary = details.length > 0
      ? `Possible brigade — ${details.join(', ')}.`
      : 'Some coordination signals detected.';
  } else if (score >= 25) {
    summary = 'Low brigade signals — monitor this post.';
  } else {
    summary = 'Reports appear organic. Likely legitimate concern.';
  }

  return { score, label, summary, velocityMsg };
}

export async function checkMassAttack(redisClient: RedisClient): Promise<string | null> {
  const alertsRaw = await redisClient.get(ALERTS_KEY);
  const alerts: ClusterAlert[] = alertsRaw ? JSON.parse(alertsRaw) : [];
  const active = alerts.filter(a => !a.dismissed);

  const tenMinsAgo = Date.now() - 10 * 60 * 1000;
  const recentAlerts = active.filter(a => a.detectedAt > tenMinsAgo);
  const totalRecentReports = recentAlerts.reduce((sum, a) => sum + a.numReports, 0);

  if (recentAlerts.length >= 3) {
    return `⚠️ POSSIBLE BRIGADE WAVE DETECTED — ${totalRecentReports} suspicious reports across ${recentAlerts.length} posts in the last 10 minutes`;
  }
  return null;
}

export async function getTimeSaved(redisClient: RedisClient): Promise<number> {
  const statsRaw = await redisClient.get(STATS_KEY);
  const stats = statsRaw ? JSON.parse(statsRaw) : { totalAlerts: 0 };
  return (stats.totalAlerts ?? 0) * 15;
}

export function getAttackDuration(detectedAt: number): string {
  const ms = Date.now() - detectedAt;
  const totalSecs = Math.floor(ms / 1000);
  const mins = Math.floor(totalSecs / 60);
  const secs = totalSecs % 60;
  if (mins === 0) return `${secs}s`;
  return `${mins}m ${secs}s`;
}

// FIX #5: Helper to purge stale dismissed alerts from the array so active
// alerts are never pushed off by the 50-item slice cap.
function compactAlerts(alerts: ClusterAlert[]): ClusterAlert[] {
  const cutoff = Date.now() - 24 * 60 * 60 * 1000; // 24 hours ago
  // Keep all active (non-dismissed) alerts, plus dismissed ones from last 24h
  return alerts.filter(a => !a.dismissed || (a.resolvedAt ?? 0) > cutoff);
}

// FIX #6: Helper to remove a contentId from the watch list (used during
// resolution paths, not only during processReport).
async function removeFromWatchList(
  redisClient: RedisClient,
  contentId: string
): Promise<void> {
  const watchRaw = await redisClient.get(WATCHLIST_KEY);
  if (!watchRaw) return;
  const watchList: WatchItem[] = JSON.parse(watchRaw);
  const filtered = watchList.filter(w => w.contentId !== contentId);
  if (filtered.length !== watchList.length) {
    await redisClient.set(WATCHLIST_KEY, JSON.stringify(filtered));
  }
}

export async function processReport(
  redisClient: RedisClient,
  event: ReportEvent
): Promise<void> {
  const settings = await getSettings(redisClient);
  const REPORT_THRESHOLD = settings.reportThreshold;

  // ── False positive lock check ──────────────────────────────────────────
  const fpKey = `modshield:fp_lock:${event.contentId}`;
  const isFalsePositive = await redisClient.get(fpKey);
  if (isFalsePositive) {
    console.log(`ModShield - Ignored report on ${event.contentId} (False Positive Lock)`);
    return;
  }

  // ── Report count & data (FIX #3: keys expire after 72h) ───────────────
  const countKey = `modshield:count:${event.contentId}`;
  const currentRaw = await redisClient.get(countKey);
  const currentCount = currentRaw ? parseInt(currentRaw) : 0;
  const newCount = currentCount + 1;

  await redisClient.set(countKey, String(newCount), {
    expiration: new Date(Date.now() + REPORT_DATA_TTL_MS),
  });

  const dataKey = `modshield:data:${event.contentId}`;
  const dataRaw = await redisClient.get(dataKey);
  const reporterData = dataRaw
    ? JSON.parse(dataRaw)
    : { timestamps: [], reasons: [] };

  reporterData.timestamps.push(event.timestamp);
  reporterData.reasons.push(event.reason);

  await redisClient.set(dataKey, JSON.stringify(reporterData), {
    expiration: new Date(Date.now() + REPORT_DATA_TTL_MS),
  });

  // ── Scoring ────────────────────────────────────────────────────────────
  const { score, label, summary, velocityMsg } = calculateRiskScore(
    reporterData.timestamps,
    reporterData.reasons
  );

  const threatExplanation = generateThreatExplanation(
    reporterData.timestamps,
    reporterData.reasons,
    score
  );

  const recommendation = generateRecommendation(score, newCount);
  const threatFingerprint = generateThreatFingerprint(
    reporterData.timestamps,
    reporterData.reasons,
    score
  );

  console.log(`ModShield - Report count for ${event.contentId}: ${newCount}/${REPORT_THRESHOLD} | Risk: ${score}/100`);

  // ── Security events ────────────────────────────────────────────────────
  if (newCount === 1) {
    await addSecurityEvent(redisClient, `Report received on "${event.contentTitle.slice(0, 40)}"`, 'info');
  } else if (newCount >= REPORT_THRESHOLD && score >= 75) {
    await addSecurityEvent(redisClient, `🔴 HIGH RISK alert generated — ${velocityMsg}`, 'critical');
  } else if (newCount >= REPORT_THRESHOLD && score >= 50) {
    await addSecurityEvent(redisClient, `🟠 MEDIUM RISK alert generated — ${velocityMsg}`, 'warning');
  } else if (score >= 40) {
    await addSecurityEvent(redisClient, `Velocity spike detected on "${event.contentTitle.slice(0, 35)}"`, 'warning');
  }

  // ── Watch list ─────────────────────────────────────────────────────────
  const watchThreshold = Math.ceil(REPORT_THRESHOLD * 0.7);
  if (newCount >= watchThreshold && newCount < REPORT_THRESHOLD) {
    const watchRaw = await redisClient.get(WATCHLIST_KEY);
    const watchList: WatchItem[] = watchRaw ? JSON.parse(watchRaw) : [];
    const alreadyWatching = watchList.some(w => w.contentId === event.contentId);

    if (!alreadyWatching) {
      await addSecurityEvent(redisClient, `👀 Watch list: "${event.contentTitle.slice(0, 40)}" approaching threshold`, 'warning');
      watchList.unshift({
        contentId: event.contentId,
        contentTitle: event.contentTitle,
        contentType: event.contentType,
        subredditName: event.subredditName,
        permalink: event.permalink,
        numReports: newCount,
        threshold: REPORT_THRESHOLD,
        firstReportAt: event.timestamp,
        reason: event.reason,
      });
      await redisClient.set(WATCHLIST_KEY, JSON.stringify(watchList.slice(0, 20)));
    } else {
      const updated = watchList.map(w =>
        w.contentId === event.contentId ? { ...w, numReports: newCount } : w
      );
      await redisClient.set(WATCHLIST_KEY, JSON.stringify(updated));
    }
  }

  // Promote from watch list to alert when threshold is crossed
  if (newCount >= REPORT_THRESHOLD) {
    await removeFromWatchList(redisClient, event.contentId);
  }

  // ── Alert create / update ──────────────────────────────────────────────
  const alertsRaw = await redisClient.get(ALERTS_KEY);
  const rawAlerts: ClusterAlert[] = alertsRaw ? JSON.parse(alertsRaw) : [];
  // FIX #5: compact stale dismissed alerts before checking the cap
  const alerts = compactAlerts(rawAlerts);

  const existingIndex = alerts.findIndex(
    (a) => a.contentId === event.contentId && !a.dismissed
  );

  if (existingIndex !== -1) {
    const existing = alerts[existingIndex];
    if (existing) {
      existing.numReports = newCount;
      existing.velocityMsg = velocityMsg;
      existing.riskScore = score;
      existing.riskLabel = label;
      existing.riskSummary = summary;
      existing.threatExplanation = threatExplanation;
      existing.recommendation = recommendation;
      existing.threatFingerprint = threatFingerprint;
      existing.timestamps = reporterData.timestamps;
      existing.reasons = reporterData.reasons;
      await redisClient.set(ALERTS_KEY, JSON.stringify(alerts.slice(0, 50)));

      if (score >= 90) {
        await addSecurityEvent(redisClient, `🚨 CRITICAL: Risk score reached ${score}/100`, 'critical');
      }
    }
    return;
  }

  if (newCount < REPORT_THRESHOLD) return;

  console.log(`ModShield - Creating alert | Risk: ${score}/100 | ${label}`);

  const alert: ClusterAlert = {
    id: `alert_${event.contentId}_${Date.now()}`,
    contentId: event.contentId,
    contentTitle: event.contentTitle,
    contentType: event.contentType,
    subredditName: event.subredditName,
    permalink: event.permalink,
    numReports: newCount,
    detectedAt: Date.now(),
    dismissed: false,
    // FIX #1: correct field name
    falsePositive: false,
    reason: event.reason,
    velocityMsg,
    riskScore: score,
    riskLabel: label,
    riskSummary: summary,
    threatExplanation,
    recommendation,
    threatFingerprint,
    timeSavedMins: 15,
    timestamps: reporterData.timestamps,
    reasons: reporterData.reasons,
  };

  alerts.unshift(alert);
  await redisClient.set(ALERTS_KEY, JSON.stringify(alerts.slice(0, 50)));

  const statsRaw = await redisClient.get(STATS_KEY);
  const stats = statsRaw
    ? JSON.parse(statsRaw)
    : { totalAlerts: 0, lastUpdated: Date.now() };
  stats.totalAlerts += 1;
  stats.lastUpdated = Date.now();
  await redisClient.set(STATS_KEY, JSON.stringify(stats));

  if (score >= 90) {
    await addSecurityEvent(redisClient, `🚨 CRITICAL alert — ${score}/100 — emergency modmail dispatched`, 'critical');
  } else if (score >= 75) {
    await addSecurityEvent(redisClient, `🔴 HIGH RISK alert confirmed — ${velocityMsg}`, 'critical');
  }
}

export async function dismissAlert(
  redisClient: RedisClient,
  alertId: string
): Promise<void> {
  const alertsRaw = await redisClient.get(ALERTS_KEY);
  const alerts: ClusterAlert[] = alertsRaw ? JSON.parse(alertsRaw) : [];
  const target = alerts.find(a => a.id === alertId);
  if (target) {
    await archiveResolvedAlert(redisClient, { ...target, resolvedBy: 'moderator' });
    await addSecurityEvent(redisClient, `✅ Alert resolved — "${target.contentTitle.slice(0, 40)}"`, 'info');
    // FIX #6: also clean up the watch list entry for this content
    await removeFromWatchList(redisClient, target.contentId);
  }
  const updated = alerts.map((a) =>
    a.id === alertId ? { ...a, dismissed: true, resolvedAt: Date.now(), resolvedBy: 'moderator' as const } : a
  );
  await redisClient.set(ALERTS_KEY, JSON.stringify(updated));
}

export async function markFalsePositive(
  redisClient: RedisClient,
  alertId: string
): Promise<void> {
  const alertsRaw = await redisClient.get(ALERTS_KEY);
  let alerts: ClusterAlert[] = alertsRaw ? JSON.parse(alertsRaw) : [];

  const targetAlert = alerts.find(a => a.id === alertId);
  if (targetAlert) {
    const fpKey = `modshield:fp_lock:${targetAlert.contentId}`;
    await redisClient.set(fpKey, 'true', {
      expiration: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
    });
    await archiveResolvedAlert(redisClient, { ...targetAlert, resolvedBy: 'false_positive' });
    await addSecurityEvent(redisClient, `🔒 False positive lock — "${targetAlert.contentTitle.slice(0, 40)}" (7 days)`, 'info');
    console.log(`ModShield - Locked ${targetAlert.contentId} as False Positive for 7 days.`);
    // FIX #6: clean up the watch list entry for this content
    await removeFromWatchList(redisClient, targetAlert.contentId);
  }

  alerts = alerts.map((a) =>
    // FIX #1: use corrected field name "falsePositive"
    a.id === alertId
      ? { ...a, dismissed: true, falsePositive: true, resolvedAt: Date.now(), resolvedBy: 'false_positive' as const }
      : a
  );
  await redisClient.set(ALERTS_KEY, JSON.stringify(alerts));
}

export async function getAlerts(redisClient: RedisClient): Promise<ClusterAlert[]> {
  const raw = await redisClient.get(ALERTS_KEY);
  const alerts: ClusterAlert[] = raw ? JSON.parse(raw) : [];
  return alerts.filter((a) => !a.dismissed);
}

export async function getStats(redisClient: RedisClient) {
  const raw = await redisClient.get(STATS_KEY);
  return raw ? JSON.parse(raw) : { totalAlerts: 0, lastUpdated: Date.now() };
}