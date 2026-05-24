import { Hono } from 'hono';
import type { UiResponse } from '@devvit/web/shared';
import { redis, reddit } from '@devvit/web/server';
import {
  getAlerts,
  getStats,
  getSettings,
  getWatchList,
  checkMassAttack,
  getTimeSaved,
  getSecurityEvents,
  getResolvedAlerts,
  getAttackDuration,
} from '../core/detection.js';

export const menu = new Hono();

menu.post('/open-dashboard', async (c) => {
  try {
    const body = await c.req.json();
    console.log('ModShield dashboard body:', JSON.stringify(body));

    let subredditName = '';

    // Bulletproof subreddit name fetching
    try {
      if (body?.targetId && body.targetId.startsWith('t5_')) {
        const sub = await reddit.getSubredditById(body.targetId);
        subredditName = sub?.name || '';
      } else {
        const currentSub = await reddit.getCurrentSubreddit();
        subredditName = currentSub.name;
      }
    } catch (e) {
      console.error('Failed to resolve subreddit name:', e);
    }

    console.log('ModShield subredditName resolved:', subredditName);

    if (subredditName) {
      await redis.set('modshield:subreddit_name', subredditName);
    }

    const alerts = await getAlerts(redis);
    const stats = await getStats(redis);
    const settings = await getSettings(redis);
    const watchList = await getWatchList(redis);
    const massAttackMsg = await checkMassAttack(redis);
    const timeSavedMins = await getTimeSaved(redis);
    const securityEvents = await getSecurityEvents(redis);
    const resolvedAlerts = await getResolvedAlerts(redis);

    const totalAlerts = stats.totalAlerts ?? 0;
    const activeCount = alerts.length;
    const watchCount = watchList.length;
    const timeSavedHours = (timeSavedMins / 60).toFixed(1);

    const fields: any[] = [];

    // ── Critical Threat Banner ─────────────────────────────────────────────
    const criticalAlert = alerts.find(a => (a.riskScore ?? 0) >= 90);
    if (criticalAlert) {
      fields.push({
        name: 'critical_banner',
        label: '🚨 CRITICAL THREAT ACTIVE',
        type: 'boolean',
        defaultValue: false,
        disabled: true,
        helpText: `Immediate moderator attention recommended.\nRisk Score: ${criticalAlert.riskScore}/100 — "${criticalAlert.contentTitle.slice(0, 50)}"`,
      });
    }

    // ── Brigade Wave Banner ────────────────────────────────────────────────
    if (massAttackMsg) {
      fields.push({
        name: 'mass_attack_banner',
        label: '⚠️ BRIGADE WAVE DETECTED',
        type: 'boolean',
        defaultValue: false,
        disabled: true,
        helpText: massAttackMsg,
      });
    }

    // ── Header Stats ───────────────────────────────────────────────────────
    fields.push({
      name: 'header_info',
      label: activeCount > 0
        ? `🚨 ACTIVE THREATS (${activeCount}) | 👀 Watching (${watchCount}) | Total Caught: ${totalAlerts}`
        : watchCount > 0
          ? `👀 WATCHING (${watchCount}) | Total Caught: ${totalAlerts}`
          : `✅ ALL CLEAR | Total Caught: ${totalAlerts}`,
      type: 'boolean',
      defaultValue: activeCount === 0,
      disabled: true,
      helpText: `📉 Est. moderation workload reduced: ${timeSavedHours} hours | Current threshold: ${settings.reportThreshold} reports`,
    });

    // ── Recent Security Events ─────────────────────────────────────────────
    if (securityEvents.length > 0) {
      const eventLines = securityEvents.slice(0, 8).map(ev => {
        const d = new Date(ev.timestamp);
        const hh = String(d.getUTCHours()).padStart(2, '0');
        const mm = String(d.getUTCMinutes()).padStart(2, '0');
        const ss = String(d.getUTCSeconds()).padStart(2, '0');
        return `[${hh}:${mm}:${ss}] ${ev.message}`;
      });

      fields.push({
        name: 'security_events',
        label: '📡 Recent Security Events',
        type: 'boolean',
        defaultValue: false,
        disabled: true,
        helpText: eventLines.join('\n'),
      });
    }

    // ── Watch List ─────────────────────────────────────────────────────────
    if (watchCount > 0) {
      fields.push({
        name: 'watchlist_info',
        label: `👀 Watch List (${watchCount} approaching threshold)`,
        type: 'boolean',
        defaultValue: false,
        disabled: true,
        helpText: watchList.slice(0, 3).map((w, i) => {
          const pct = Math.round((w.numReports / w.threshold) * 100);
          return `${i + 1}. "${w.contentTitle.slice(0, 40)}" — ${w.numReports}/${w.threshold} (${pct}%)`;
        }).join('\n'),
      });
    }

    // ── Active Alerts ──────────────────────────────────────────────────────
    if (activeCount > 0) {
      alerts.slice(0, 5).forEach((alert, i) => {
        const time = Math.floor((Date.now() - alert.detectedAt) / 60000);
        const timeStr = time < 60 ? `${time}m ago` : `${Math.floor(time / 60)}h ago`;
        const type = alert.contentType === 'post' ? '📄 POST' : '💬 COMMENT';
        const score = alert.riskScore ?? 0;
        const duration = getAttackDuration(alert.detectedAt);

        const severityLine = score >= 75
          ? `🔴 HIGH RISK — ${score}/100`
          : score >= 50
            ? `🟠 MEDIUM RISK — ${score}/100`
            : score >= 25
              ? `🟡 LOW RISK — ${score}/100`
              : `🟢 LIKELY LEGITIMATE — ${score}/100`;

        fields.push({
          name: `alert_info_${i}`,
          label: `⚠️ Alert ${i + 1}: ${type} — ${alert.numReports} reports — ${timeStr}`,
          type: 'boolean',
          defaultValue: false,
          disabled: true,
          helpText:
            `"${alert.contentTitle.slice(0, 55)}"\n` +
            `${severityLine} | ${alert.velocityMsg}\n` +
            `⏱ Attack active for ${duration}\n` +
            `${alert.riskSummary ?? ''}`,
        });

        if (alert.threatFingerprint) {
          fields.push({
            name: `fingerprint_${i}`,
            label: `🧠 Threat Fingerprint`,
            type: 'boolean',
            defaultValue: false,
            disabled: true,
            helpText: alert.threatFingerprint,
          });
        }

        if (alert.threatExplanation) {
          fields.push({
            name: `threat_explain_${i}`,
            label: `🔍 Threat Intelligence`,
            type: 'boolean',
            defaultValue: false,
            disabled: true,
            helpText: alert.threatExplanation,
          });
        }

        if (alert.recommendation) {
          fields.push({
            name: `recommendation_${i}`,
            label: `🎯 Recommended Action`,
            type: 'boolean',
            defaultValue: false,
            disabled: true,
            helpText: alert.recommendation,
          });
        }

        if (alert.contentType === 'post') {
          fields.push({
            name: `remove_${i}`,
            label: `🗑️ Remove Post & Dismiss Alert`,
            type: 'boolean',
            defaultValue: false,
          });
        }

        fields.push({
          name: `fp_${i}`,
          label: `✅ Mark as False Positive (ignores reports for 7 days)`,
          type: 'boolean',
          defaultValue: false,
        });
      });
    }

    // ── Recently Resolved ──────────────────────────────────────────────────
    if (resolvedAlerts.length > 0) {
      const resolvedLines = resolvedAlerts.slice(0, 5).map((r, i) => {
        const label = r.resolvedBy === 'false_positive'
          ? 'Marked false positive'
          : r.resolvedBy === 'auto'
            ? 'Auto-dismissed'
            : 'Removed by moderator';
        return `${i + 1}. "${r.contentTitle.slice(0, 40)}" — ${label}`;
      });

      fields.push({
        name: 'recently_resolved',
        label: `🧹 Recently Resolved (${Math.min(resolvedAlerts.length, 5)})`,
        type: 'boolean',
        defaultValue: false,
        disabled: true,
        helpText: resolvedLines.join('\n'),
      });
    }

    // ── Empty state ────────────────────────────────────────────────────────
    if (activeCount === 0 && watchCount === 0) {
      fields.push({
        name: 'status',
        label: '📊 Subreddit Status',
        type: 'boolean',
        defaultValue: true,
        disabled: true,
        helpText: 'No coordinated attack clusters detected. ModShield is actively monitoring every report in real time.',
      });
    }

    // ── Send Test Weekly Report ────────────────────────────────────────────
    fields.push({
      name: 'send_test_report',
      label: `📬 Send Test Weekly Report to Modmail`,
      type: 'boolean',
      defaultValue: false,
      helpText: 'Check this and click Apply to instantly send the weekly threat intelligence report to modmail.',
    });

    const firstAlert = alerts[0];
    const redirectUrl = firstAlert?.permalink
      ? `https://reddit.com${firstAlert.permalink}`
      : `https://reddit.com/r/${subredditName || 'mod'}/about/reports/`;

    const alertMeta = alerts.slice(0, 5).map(a => ({
      id: a.id,
      contentId: a.contentId,
      contentType: a.contentType,
    }));

    // ── Emergency Modmail for Risk >= 90 ──────────────────────────────────
    // FIX #2: Deduplicate emergency modmail — only send once per alert ID,
    // not every time the dashboard is opened while the alert is active.
    if (criticalAlert && subredditName) {
      try {
        const mailSentKey = `modshield:critical_mail_sent:${criticalAlert.id}`;
        const alreadySent = await redis.get(mailSentKey);

        if (!alreadySent) {
          const alertText = [
            '# 🚨 CRITICAL THREAT DETECTED',
            '',
            '**Immediate moderator attention recommended.**',
            '',
            `**Post:** "${criticalAlert.contentTitle}"`,
            `**Risk Score:** ${criticalAlert.riskScore}/100 — ${criticalAlert.riskLabel}`,
            `**Reports:** ${criticalAlert.numReports} reports`,
            `**Velocity:** ${criticalAlert.velocityMsg}`,
            '',
            criticalAlert.threatExplanation ?? '',
            '',
            '**Open Mod Tools → Open ModShield Dashboard to take action.**',
          ].join('\n');

          await reddit.modMail.createConversation({
            subredditName: subredditName,
            subject: '🚨 CRITICAL: ModShield detected a high-confidence brigade attack',
            body: alertText,
            isAuthorHidden: true,
          });

          // Mark as sent for 1 hour so re-opening the dashboard doesn't re-fire
          await redis.set(mailSentKey, 'true', {
            expiration: new Date(Date.now() + 60 * 60 * 1000),
          });
        }
      } catch (err) {
        console.error('Emergency modmail error:', err);
      }
    }

    return c.json<UiResponse>(
      {
        showForm: {
          name: 'dashboardView',
          form: {
            title: '🛡️ ModShield Dashboard',
            fields,
            acceptLabel: activeCount > 0 ? 'Apply Selected Actions' : 'Close Dashboard',
            cancelLabel: activeCount > 0 ? 'Cancel' : 'Back',
          },
          data: {
            redirectUrl,
            alertMeta: JSON.stringify(alertMeta),
          },
        },
      },
      200
    );
  } catch (e) {
    console.error('menu error:', e);
    return c.json<UiResponse>(
      { showToast: { text: '🛡️ ModShield is active!', appearance: 'success' } },
      200
    );
  }
});

menu.post('/open-settings', async (c) => {
  try {
    const settings = await getSettings(redis);

    return c.json<UiResponse>(
      {
        showForm: {
          name: 'modshieldSettings',
          form: {
            title: '🛡️ ModShield Settings',
            fields: [
              {
                name: 'reportThreshold',
                label: 'Report threshold',
                type: 'number',
                defaultValue: settings.reportThreshold,
                helpText: 'Number of reports needed to trigger an alert (default: 3)',
                required: true,
              }
            ],
            acceptLabel: 'Save Settings',
            cancelLabel: 'Cancel',
          },
          data: {},
        },
      },
      200
    );
  } catch (e) {
    console.error('settings error:', e);
    return c.json<UiResponse>(
      { showToast: { text: 'Failed to load settings.', appearance: 'neutral' } },
      200
    );
  }
});

menu.post('/reset-data', async (c) => {
  try {
    await redis.del('modshield:alerts');
    await redis.del('modshield:stats');
    await redis.del('modshield:watchlist');
    await redis.del('modshield:security_events');
    await redis.del('modshield:resolved');
    await redis.del('modshield:subreddit_name');
    return c.json<UiResponse>(
      { showToast: { text: '✅ ModShield data reset!', appearance: 'success' } },
      200
    );
  } catch (e) {
    return c.json<UiResponse>(
      { showToast: { text: 'Reset failed.', appearance: 'neutral' } },
      200
    );
  }
});