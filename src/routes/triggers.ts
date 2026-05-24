import { Hono } from 'hono';
import { reddit, redis } from '@devvit/web/server';
import { processReport, ReportEvent, addSecurityEvent, getAlerts, getStats, getSettings } from '../core/detection.js';

export const triggers = new Hono();

triggers.post('/on-app-install', async (c) => {
  try {
    const body = await c.req.json();
    const subredditName = body?.subreddit?.name ?? '';

    console.log('ModShield installed on:', subredditName);

    // Seed initial security events so the feed looks alive from day one
    await addSecurityEvent(redis, '🛡️ ModShield installed and monitoring active', 'info');
    await addSecurityEvent(redis, `⚙️ Default threshold set to 3 reports`, 'info');
    await addSecurityEvent(redis, '✅ All systems operational', 'info');

    if (subredditName) {
      await reddit.sendPrivateMessage({
        to: `/r/${subredditName}`,
        subject: '🛡️ ModShield Installed — Quick Setup Guide',
        text: [
          '# Welcome to ModShield!',
          '',
          'ModShield is now actively monitoring your subreddit for coordinated report attacks.',
          '',
          '## How It Works',
          'ModShield watches every report in real time. When the same post or comment',
          'receives multiple reports rapidly, it fires an alert with a',
          'Brigade Risk Score (0-100) so you can act fast.',
          '',
          '## Getting Started',
          '1. Go to your subreddit',
          '2. Click **Mod Tools** in the top right',
          '3. Click **Open ModShield Dashboard** to see active alerts',
          '4. Click **ModShield Settings** to configure your thresholds',
          '',
          '## Brigade Risk Score',
          'Each alert gets a score from 0-100 based on:',
          '- Attack Velocity (how fast the reports were submitted)',
          '- Reason Similarity (did they all copy/paste the same reason?)',
          '',
          '🔴 75-100 = High confidence brigade',
          '🟠 50-74 = Possible brigade',
          '🟡 25-49 = Low risk, monitor',
          '🟢 0-24 = Likely legitimate',
          '',
          '## Weekly Reports',
          'Every Monday at 9am UTC, ModShield sends a full threat intelligence summary to this modmail.',
          'You can also trigger a test report any time from the Dashboard.',
          '',
          'Questions? Visit r/Devvit for support.',
          '',
          '— The ModShield Team',
        ].join('\n'),
      });
    }

    return c.json({ success: true }, 200);
  } catch (e) {
    console.error('ModShield install error:', e);
    return c.json({ success: true }, 200);
  }
});

triggers.post('/on-app-upgrade', async (c) => {
  return c.json({ success: true }, 200);
});

// ── Weekly Cron: Brigade Intelligence Report ───────────────────────────────────
triggers.post('/weekly-report', async (c) => {
  try {
    const body = await c.req.json();
    const subredditName = body?.subreddit?.name ?? '';

    if (!subredditName) return c.json({ success: true }, 200);

    const stats = await getStats(redis);
    const settings = await getSettings(redis);
    const activeAlerts = await getAlerts(redis);

    const highRiskCount = activeAlerts.filter(a => (a.riskScore ?? 0) >= 75).length;
    // FIX: was "a.falsPositive" (typo) — always returned 0. Corrected to "a.falsePositive".
    const fpCount = activeAlerts.filter(a => a.falsePositive).length;
    const timeSavedHours = ((stats.totalAlerts ?? 0) * 15 / 60).toFixed(1);

    const fingerprintLines = activeAlerts.slice(0, 5).map((a, i) =>
      `${i + 1}. "${a.contentTitle.slice(0, 45)}" — ${a.riskLabel ?? '⚪'} (${a.riskScore ?? 0}/100) | ${a.velocityMsg}`
    );

    await reddit.sendPrivateMessage({
      to: `/r/${subredditName}`,
      subject: '📊 ModShield Weekly Threat Intelligence Report',
      text: [
        '# 📊 ModShield Weekly Threat Intelligence Report',
        '',
        '## Summary',
        `- **Total clusters intercepted:** ${stats.totalAlerts ?? 0}`,
        `- **High-risk attacks detected:** ${highRiskCount}`,
        `- **False positives prevented:** ${fpCount}`,
        `- **Estimated mod time saved:** ${timeSavedHours} hours`,
        `- **Current report threshold:** ${settings.reportThreshold} reports`,
        '',
        '## Active Threat Fingerprints',
        fingerprintLines.length > 0
          ? fingerprintLines.join('\n')
          : '- No active threats at this time.',
        '',
        '## Status',
        activeAlerts.length > 0
          ? `⚠️ ${activeAlerts.length} active alert(s) require moderator attention.`
          : '✅ All clear — no active brigade threats.',
        '',
        '**Open Mod Tools → Open ModShield Dashboard to review and take action.**',
        '',
        '— ModShield Automated Intelligence System',
      ].join('\n'),
    });

    await addSecurityEvent(redis, '📊 Weekly threat intelligence report sent to modmail', 'info');
    return c.json({ success: true }, 200);
  } catch (e) {
    console.error('ModShield weekly report error:', e);
    return c.json({ success: true }, 200);
  }
});

triggers.post('/PostReport', async (c) => {
  try {
    const event = await c.req.json();
    const post = event.post;
    const subreddit = event.subreddit;

    if (!post || !subreddit) return c.json({ success: true }, 200);

    const reportEvent: ReportEvent = {
      timestamp: Date.now(),
      contentType: 'post',
      contentId: post.id,
      contentTitle: post.title,
      subredditName: subreddit.name ?? '',
      reason: event.reason ?? 'Unknown',
      numReports: post.numReports ?? 1,
      authorId: post.authorId,
      permalink: post.permalink ?? '',
    };

    await processReport(redis, reportEvent);
    return c.json({ success: true }, 200);
  } catch (e) {
    console.error('ModShield PostReport error:', e);
    return c.json({ success: false }, 200);
  }
});

triggers.post('/CommentReport', async (c) => {
  try {
    const event = await c.req.json();
    const comment = event.comment;
    const subreddit = event.subreddit;

    if (!comment || !subreddit) return c.json({ success: true }, 200);

    const reportEvent: ReportEvent = {
      timestamp: Date.now(),
      contentType: 'comment',
      contentId: comment.id,
      contentTitle: comment.body?.slice(0, 80) ?? 'Comment',
      subredditName: subreddit.name ?? '',
      reason: event.reason ?? 'Unknown',
      numReports: comment.numReports ?? 1,
      authorId: comment.authorId ?? '',
      permalink: '',
    };

    await processReport(redis, reportEvent);
    return c.json({ success: true }, 200);
  } catch (e) {
    console.error('ModShield CommentReport error:', e);
    return c.json({ success: false }, 200);
  }
});