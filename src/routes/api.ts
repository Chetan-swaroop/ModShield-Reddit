import { Hono } from 'hono';
import { redis } from '@devvit/web/server';
import { getAlerts, getStats, dismissAlert } from '../core/detection.js';

export const api = new Hono();

// Get all active alerts
api.get('/alerts', async (c) => {
  try {
    const alerts = await getAlerts(redis);
    return c.json({ alerts }, 200);
  } catch (e) {
    console.error('ModShield get alerts error:', e);
    return c.json({ alerts: [] }, 200);
  }
});

// Dismiss an alert
api.post('/dismiss/:alertId', async (c) => {
  try {
    const alertId = c.req.param('alertId');
    await dismissAlert(redis, alertId);
    return c.json({ success: true }, 200);
  } catch (e) {
    return c.json({ success: false }, 200);
  }
});

// Get stats
api.get('/stats', async (c) => {
  try {
    const stats = await getStats(redis);
    return c.json({ stats }, 200);
  } catch (e) {
    return c.json({ stats: { totalAlerts: 0, lastUpdated: Date.now() } }, 200);
  }
});

// Seed a test alert
api.get('/seed-test', async (c) => {
  try {
    const testAlert = [{
      id: 'test_001',
      contentId: 'abc123',
      contentTitle: 'Test post — coordinated attack simulation',
      contentType: 'post',
      subredditName: 'modshield_r_dev',
      permalink: '',
      numReports: 5,
      detectedAt: Date.now(),
      dismissed: false,
      falsPositive: false,
      reason: 'Spam',
      velocityMsg: '5 reports in 14 seconds'
    }];
    await redis.set('modshield:alerts', JSON.stringify(testAlert));
    return c.json({ success: true }, 200);
  } catch (e) {
    return c.json({ success: false }, 200);
  }
});

// Reset all ModShield data (testing only)
api.get('/reset', async (c) => {
  try {
    await redis.del('modshield:alerts');
    await redis.del('modshield:stats');
    await redis.del('modshield:watchlist');
    return c.json({ success: true, message: 'Reset complete' }, 200);
  } catch (e) {
    return c.json({ success: false }, 200);
  }
});