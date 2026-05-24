import { Hono } from 'hono';
import type { UiResponse } from '@devvit/web/shared';
import { redis, reddit } from '@devvit/web/server';
import {
  saveSettings,
  dismissAlert,
  markFalsePositive,
  getAlerts,
  getStats,
  getSettings,
  addSecurityEvent,
  addResolvedAlert,
} from '../core/detection.js';

export const forms = new Hono();

forms.post('/mop-comment-submit', async (c) => {
  return c.json({ success: true }, 200);
});

forms.post('/mop-post-submit', async (c) => {
  return c.json({ success: true }, 200);
});

forms.post('/dashboard-view', async (c) => {
  try {
    const body = await c.req.json();

    let subredditName = await redis.get('modshield:subreddit_name');

    // Fallback if Redis is completely empty
    if (!subredditName) {
      try {
        const currentSub = await reddit.getCurrentSubreddit();
        subredditName = currentSub.name;
        await redis.set('modshield:subreddit_name', subredditName);
      } catch (e) {
        console.error('Could not fetch fallback subreddit name');
      }
    }

    console.log('ModShield form executing for r/', subredditName);

    let removedCount = 0;
    let falsePositiveCount = 0;

    // FIX #7: Fetch alerts once at the top. The same list is used for
    // all mutation lookups AND for the final redirect — no second fetch needed.
    const alerts = await getAlerts(redis);

    // ── Send Test Weekly Report ────────────────────────────────────────────
    if (body?.send_test_report === true) {
      try {
        if (!subredditName) {
          return c.json<UiResponse>(
            { showToast: { text: '⚠️ Subreddit not detected. Re-open dashboard and try again.', appearance: 'neutral' } },
            200
          );
        }

        const stats = await getStats(redis);
        const settings = await getSettings(redis);
        const highRiskCount = alerts.filter(a => (a.riskScore ?? 0) >= 75).length;
        const timeSavedHours = ((stats.totalAlerts ?? 0) * 15 / 60).toFixed(1);

        const fingerprintLines = alerts.slice(0, 3).map((a, i) =>
          `${i + 1}. "${a.contentTitle.slice(0, 45)}" — ${a.riskLabel ?? '⚪'} (${a.riskScore ?? 0}/100) | ${a.velocityMsg}`
        );

        const reportText = [
          '# 📊 ModShield Weekly Threat Intelligence Report',
          '',
          '> *This is a test report triggered manually from the dashboard.*',
          '',
          '## Summary',
          `- **Total clusters intercepted:** ${stats.totalAlerts ?? 0}`,
          `- **High-risk attacks detected:** ${highRiskCount}`,
          `- **Estimated mod time saved:** ${timeSavedHours} hours`,
          `- **Current report threshold:** ${settings.reportThreshold} reports`,
          '',
          '## Active Threat Fingerprints',
          fingerprintLines.length > 0
            ? fingerprintLines.join('\n')
            : '- No active threats at this time.',
          '',
          '## Status',
          alerts.length > 0
            ? `⚠️ ${alerts.length} active alert(s) require moderator attention.`
            : '✅ All clear — no active brigade threats.',
          '',
          '**Open Mod Tools → Open ModShield Dashboard to review and take action.**',
          '',
          '— ModShield Automated Intelligence System',
        ].join('\n');

        await reddit.modMail.createConversation({
          subredditName: subredditName,
          subject: '📊 ModShield Weekly Threat Intelligence Report (Test)',
          body: reportText,
          isAuthorHidden: true,
        });

        await addSecurityEvent(redis, '📬 Test weekly report sent to modmail', 'info');

        return c.json<UiResponse>(
          { showToast: { text: '📬 Weekly report sent to modmail!', appearance: 'success' } },
          200
        );
      } catch (e) {
        console.error('Test weekly report error:', e);
        return c.json<UiResponse>(
          { showToast: { text: 'Failed to send test report. Check modmail permissions.', appearance: 'neutral' } },
          200
        );
      }
    }

    // ── Remove actions ─────────────────────────────────────────────────────
    const removeKeys = Object.keys(body).filter(
      k => k.startsWith('remove_') && body[k] === true
    );

    for (const key of removeKeys) {
      const index = parseInt(key.replace('remove_', ''));
      const alert = alerts[index];
      if (!alert) continue;

      try {
        if (alert.contentType === 'post') {
          const typedId = (alert.contentId.startsWith('t3_')
            ? alert.contentId
            : `t3_${alert.contentId}`) as `t3_${string}`;
          await reddit.remove(typedId, false);
          removedCount++;
        }
        await dismissAlert(redis, alert.id);
        await addResolvedAlert(redis, alert, 'moderator');
        await addSecurityEvent(redis, `🗑️ Post removed: "${alert.contentTitle.slice(0, 40)}"`, 'info');
      } catch (e) {
        console.error(`Failed to remove ${alert.contentId}:`, e);
      }
    }

    // ── False positive actions ─────────────────────────────────────────────
    const fpKeys = Object.keys(body).filter(
      k => k.startsWith('fp_') && body[k] === true
    );

    for (const key of fpKeys) {
      const index = parseInt(key.replace('fp_', ''));
      const alert = alerts[index];
      if (!alert) continue;

      const alreadyRemoved = removeKeys.includes(`remove_${index}`);
      if (alreadyRemoved) continue;

      try {
        await markFalsePositive(redis, alert.id);
        await addResolvedAlert(redis, alert, 'false_positive');
        await addSecurityEvent(redis, `✅ False positive: "${alert.contentTitle.slice(0, 40)}"`, 'info');
        falsePositiveCount++;
      } catch (e) {
        console.error(`Failed to mark false positive ${alert.id}:`, e);
      }
    }

    if (removedCount > 0 || falsePositiveCount > 0) {
      let message = '';
      if (removedCount > 0) message += `✅ Removed ${removedCount} post${removedCount > 1 ? 's' : ''}. `;
      if (falsePositiveCount > 0) message += `✅ Marked ${falsePositiveCount} as false positive${falsePositiveCount > 1 ? 's' : ''}.`;
      return c.json<UiResponse>(
        { showToast: { text: message.trim(), appearance: 'success' } },
        200
      );
    }

    // FIX #7: Use the already-fetched alerts list for the redirect —
    // no need to call getAlerts(redis) a second time here.
    const firstAlert = alerts[0];
    if (firstAlert?.permalink) {
      return c.json<UiResponse>(
        { navigateTo: `https://reddit.com${firstAlert.permalink}` },
        200
      );
    }

    return c.json<UiResponse>(
      { showToast: { text: 'No actions taken.', appearance: 'neutral' } },
      200
    );
  } catch (e) {
    console.error('dashboard-view form error:', e);
    return c.json({ success: true }, 200);
  }
});

forms.post('/modshield-settings', async (c) => {
  try {
    const body = await c.req.json();
    const threshold = parseInt(body?.reportThreshold ?? body?.fields?.reportThreshold ?? '3');

    await saveSettings(redis, {
      reportThreshold: Math.max(2, Math.min(20, threshold)),
    });

    return c.json<UiResponse>(
      { showToast: { text: '✅ ModShield settings saved!', appearance: 'success' } },
      200
    );
  } catch (e) {
    return c.json<UiResponse>(
      { showToast: { text: 'Failed to save settings.', appearance: 'neutral' } },
      200
    );
  }
});

forms.post('/remove-post', async (c) => {
  try {
    const body = await c.req.json();
    const alertId = body?.alertId ?? body?.data?.alertId;
    const postId = body?.postId ?? body?.data?.postId;

    if (!postId) {
      return c.json<UiResponse>(
        { showToast: { text: 'No post ID found.', appearance: 'neutral' } },
        200
      );
    }

    const typedId = (postId.startsWith('t3_') ? postId : `t3_${postId}`) as `t3_${string}`;
    await reddit.remove(typedId, false);

    if (alertId) {
      await dismissAlert(redis, alertId);
    }

    return c.json<UiResponse>(
      { showToast: { text: '✅ Post removed and alert dismissed!', appearance: 'success' } },
      200
    );
  } catch (e) {
    console.error('ModShield remove error:', e);
    return c.json<UiResponse>(
      { showToast: { text: 'Failed to remove post.', appearance: 'neutral' } },
      200
    );
  }
});