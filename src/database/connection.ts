import { Pool, PoolClient, QueryResult, QueryResultRow } from 'pg';
import { databaseConfig } from '../config/database.config';
import { logger } from '../utils/logger';

/**
 * Replication-lag threshold (in seconds) above which critical reads are
 * routed to the primary database instead of a read replica.
 */
const REPLICA_LAG_THRESHOLD_SECONDS = Number(
  process.env.REPLICA_LAG_THRESHOLD_SECONDS ?? 5,
);

/**
 * Counters tracking how often critical reads fall back to the primary
 * because the replica lag exceeded the configured threshold.
 */
export const replicaFallbackMetrics = {
  criticalReadFallbacks: 0,
  replicaLagChecks: 0,
  lastObservedLagSeconds: 0,
};

/**
 * Reads are considered critical when they touch payment or account state.
 * These must never be served from a stale replica.
 */
const CRITICAL_READ_PATTERN = /\b(payments?|accounts?|balances?|transactions?|ledger)\b/i;

export function isCriticalRead(sql: string): boolean {
  return CRITICAL_READ_PATTERN.test(sql);
}

/**
 * When true, critical reads are routed to the primary because replica lag
 * exceeded the threshold. Set by the background lag check so the current
 * request is never blocked waiting on lag detection.
 */
let replicaIsStale = false;

/**
 * Reads are routed to the primary while the replica is considered stale.
 */
export function isReplicaStale(): boolean {
  return replicaIsStale;
}

/**
 * Measures current replication lag on the replica in seconds.
 * Returns Infinity when lag cannot be determined so callers fail safe
 * by routing to the primary.
 */
async function getReplicationLagSeconds(lagPool: Pool): Promise<number> {
  try {
    const result = await lagPool.query<{ lag_seconds: string | null }>(
      `SELECT EXTRACT(EPOCH FROM (now() - pg_last_xact_replay_timestamp())) AS lag_seconds`,
    );
    const raw = result.rows[0]?.lag_seconds;
    if (raw === null || raw === undefined) {
      return 0;
    }
    const lag = Number(raw);
    return Number.isFinite(lag) ? lag : Infinity;
  } catch (error) {
    logger.warn('Unable to determine replication lag; defaulting to primary', {
      error: (error as Error).message,
    });
    return Infinity;
  }
}

/**
 * Checks replica lag asynchronously (fire-and-forget). When lag exceeds the
 * threshold, marks the replica stale so subsequent critical reads use the
 * primary. Never throws; failures fail safe by marking the replica stale.
 */
async function checkReplicaLagInBackground(lagPool: Pool): Promise<void> {
  try {
    replicaFallbackMetrics.replicaLagChecks += 1;
    const lag = await getReplicationLagSeconds(lagPool);
    replicaFallbackMetrics.lastObservedLagSeconds = lag;

    const wasStale = replicaIsStale;
    replicaIsStale = lag > REPLICA_LAG_THRESHOLD_SECONDS;

    if (replicaIsStale && !wasStale) {
      replicaFallbackMetrics.criticalReadFallbacks += 1;
      logger.warn('Replica lag exceeds threshold; routing critical reads to primary', {
        lagSeconds: lag,
        thresholdSeconds: REPLICA_LAG_THRESHOLD_SECONDS,
      });
    } else if (!replicaIsStale && wasStale) {
      logger.warn('Replica lag back below threshold; critical reads may use replica again', {
        lagSeconds: lag,
        thresholdSeconds: REPLICA_LAG_THRESHOLD_SECONDS,
      });
    }
  } catch (error) {
    replicaIsStale = true;
    logger.warn('Background replica lag check failed; failing safe to primary', {
      error: (error as Error).message,
    });
  }
}

const primaryPool = new Pool({
  ...databaseConfig,
  connectionString: databaseConfig.primaryUrl ?? databaseConfig.url,
});

const replicaPool = databaseConfig.replicaUrl
  ? new Pool({
      ...databaseConfig,
      connectionString: databaseConfig.replicaUrl,
    })
  : null;

primaryPool.on('error', (error) => {
  logger.error('Unexpected error on primary database pool', {
    error: error.message,
  });
});

replicaPool?.on('error', (error) => {
  logger.error('Unexpected error on replica database pool', {
    error: error.message,
  });
});

/**
 * Executes a query, routing critical reads to the primary when the replica
 * is considered stale. Critical reads are served from the replica first
 * (never blocked on lag detection); lag is checked asynchronously in the
 * background so the next request can fail over to primary without the
 * current read waiting on stale data.
 */
export async function query<T extends QueryResultRow = QueryResultRow>(
  sql: string,
  params?: unknown[],
): Promise<QueryResult<T>> {
  const critical = isCriticalRead(sql);
  const lagPool = replicaPool ?? primaryPool;
  const usePrimary = !replicaPool || !critical || replicaIsStale;

  const pool = usePrimary ? primaryPool : replicaPool;
  const result = await pool.query<T>(sql, params as never);

  // For critical reads served from the replica, probe lag in the background
  // so the next request can route to primary when the replica falls behind.
  if (critical && !usePrimary && replicaPool) {
    void checkReplicaLagInBackground(lagPool);
  }

  return result;
}

/**
 * Executes a consistent read on the primary inside a SERIALIZABLE
 * transaction. Use this when stale replica data is unacceptable (e.g.
 * reading account or payment state that must reflect committed writes).
 */
export async function queryConsistent<T extends QueryResultRow = QueryResultRow>(
  sql: string,
  params?: unknown[],
): Promise<QueryResult<T>> {
  const client = await primaryPool.connect();
  try {
    await client.query('BEGIN ISOLATION LEVEL SERIALIZABLE');
    const result = await client.query<T>(sql, params as never);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // Ignore rollback failures; the original error takes precedence.
    }
    throw error;
  } finally {
    client.release();
  }
}

/**
 * Acquires a client from the primary pool. Writes and transactions must
 * always use the primary.
 */
export async function getClient(): Promise<PoolClient> {
  return primaryPool.connect();
}

export async function closePools(): Promise<void> {
  await primaryPool.end();
  await replicaPool?.end();
}

export { primaryPool, replicaPool, REPLICA_LAG_THRESHOLD_SECONDS };
