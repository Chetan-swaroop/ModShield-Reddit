import { Hono } from 'hono';
import { redis } from '@devvit/web/server';
import { getAlerts, getStats } from '../core/detection.js';

export const posts = new Hono();

posts.get('/dashboard-data', async (c) => {
  try {
    const alerts = await getAlerts(redis);
    const stats = await getStats(redis);
    return c.json({ alerts, stats }, 200);
  } catch (e) {
    return c.json({ alerts: [], stats: { totalAlerts: 0 } }, 200);
  }
});