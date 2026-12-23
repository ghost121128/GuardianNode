import { mkdirSync } from 'node:fs'
import path from 'node:path'

// One document per five-second bucket keeps the corresponding alerts and log
// together. Dates used for retention are wall-clock write times, not pcap times.
export async function openStore(uri, folder = 'data') {
  if (uri) {
    const { MongoClient } = await import('mongodb')
    const client = new MongoClient(uri, { serverSelectionTimeoutMS: 4000 })
    try {
      await client.connect()
      const db = client.db('guardiannode')
      const logs = db.collection('logs')
      const reviews = db.collection('reviews')
      for (const collection of [logs, reviews]) {
        await collection.createIndex({ saved: 1 }, { expireAfterSeconds: 86400 })
      }
      return {
        name: 'MongoDB',
        write: (docs) =>
          logs.bulkWrite(
            docs.map((doc) => ({
              replaceOne: {
                filter: { _id: doc.key },
                replacement: { ...doc, saved: new Date() },
                upsert: true,
              },
            })),
            { ordered: true }
          ),
        reviews: async (ns) =>
          new Map((await reviews.find({ ns }, { projection: { status: 1, revision: 1 } }).toArray())
            .map((r) => [r._id, { status: r.status, revision: r.revision ?? 0 }])),
        async review(ns, id, event) {
          const saved = new Date()
          const revision = event.revision === 1 ? { $exists: false } : event.revision - 1
          try {
            const result = await reviews.updateOne(
              { _id: id, ns, revision },
              {
                $set: { status: event.to, revision: event.revision, saved },
                $push: { history: { ...event, saved } },
              },
              { upsert: event.revision === 1 }
            )
            return Boolean(result.matchedCount || result.upsertedCount)
          } catch (error) {
            if (error.code === 11000) return false
            throw error
          }
        },
        close: () => client.close(),
      }
    } catch (err) {
      await client.close()
      throw err
    }
  }
  const { DatabaseSync } = await import('node:sqlite')
  mkdirSync(folder, { recursive: true, mode: 0o700 })
  const db = new DatabaseSync(path.join(folder, 'guardian.sqlite'))
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS logs (id TEXT PRIMARY KEY, body TEXT, saved INTEGER);
    CREATE TABLE IF NOT EXISTS reviews (id TEXT PRIMARY KEY, ns TEXT, status TEXT, saved INTEGER);
    CREATE TABLE IF NOT EXISTS review_events (
      id TEXT, revision INTEGER, actor TEXT, reason TEXT, prior TEXT, status TEXT, saved INTEGER,
      PRIMARY KEY (id, revision)
    );
  `)
  const put = db.prepare('INSERT OR REPLACE INTO logs VALUES (?, ?, unixepoch())')
  const set = db.prepare('INSERT OR REPLACE INTO reviews VALUES (?, ?, ?, unixepoch())')
  const get = db.prepare(`
    SELECT id, status,
      (SELECT MAX(revision) FROM review_events e WHERE e.id = reviews.id) AS revision
    FROM reviews WHERE ns = ?`)
  const record = db.prepare('INSERT OR IGNORE INTO review_events VALUES (?, ?, ?, ?, ?, ?, unixepoch())')
  const sweep = () =>
    db.exec(`
    DELETE FROM logs WHERE saved <= unixepoch() - 86400;
    DELETE FROM reviews WHERE saved <= unixepoch() - 86400;
    DELETE FROM review_events WHERE saved <= unixepoch() - 86400;`)
  sweep()
  let lastSweep = Date.now()
  return {
    name: 'SQLite',
    write(docs) {
      if (Date.now() - lastSweep > 60000) {
        sweep()
        lastSweep = Date.now()
      }
      db.exec('BEGIN')
      try {
        for (const doc of docs) put.run(doc.key, JSON.stringify(doc))
        db.exec('COMMIT')
      } catch (err) {
        db.exec('ROLLBACK')
        throw err
      }
    },
    reviews: (ns) => new Map(get.all(ns).map((r) => [r.id, { status: r.status, revision: r.revision ?? 0 }])),
    review(ns, id, event) {
      db.exec('BEGIN IMMEDIATE')
      try {
        const { changes } = record.run(id, event.revision, event.actor, event.reason, event.from, event.to)
        if (changes) set.run(id, ns, event.to)
        db.exec('COMMIT')
        return Boolean(changes)
      } catch (err) {
        db.exec('ROLLBACK')
        throw err
      }
    },
    close: () => db.close(),
  }
}
