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
          new Map((await reviews.find({ ns }).toArray()).map((r) => [r._id, r.status])),
        review: (ns, id, status) =>
          reviews.updateOne({ _id: id }, { $set: { ns, status, saved: new Date() } }, { upsert: true }),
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
  `)
  const put = db.prepare('INSERT OR REPLACE INTO logs VALUES (?, ?, unixepoch())')
  const set = db.prepare('INSERT OR REPLACE INTO reviews VALUES (?, ?, ?, unixepoch())')
  const get = db.prepare('SELECT * FROM reviews WHERE ns = ?')
  const sweep = () =>
    db.exec(`
    DELETE FROM logs WHERE saved <= unixepoch() - 86400;
    DELETE FROM reviews WHERE saved <= unixepoch() - 86400;`)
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
    reviews: (ns) => new Map(get.all(ns).map((r) => [r.id, r.status])),
    review: (ns, id, status) => set.run(id, ns, status),
    close: () => db.close(),
  }
}
