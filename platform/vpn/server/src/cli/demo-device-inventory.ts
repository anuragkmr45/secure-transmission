import { loadConfig } from '../config.js';
import { createPool } from '../db.js';
import { PostgresStore } from '../store/postgres.js';

if (process.env.DEMO_BOOTSTRAP_ENABLED !== 'true') {
  throw new Error('Demo device inventory is disabled. Use only the dedicated demo Compose overlay.');
}

const config = loadConfig();
const store = new PostgresStore(createPool(config.database));

try {
  const devices = await store.listDevices({ page: 1, page_size: 500 });
  if (devices.items.length === 0) {
    throw new Error('No registered devices exist; import the LAN device before preparing gateway materials.');
  }
  process.stdout.write(`${JSON.stringify({
    registered_devices: devices.items.map((device) => ({
      id: device.id,
      external_id: device.external_id,
      hostname: device.hostname,
      certificate_serial: device.certificate_serial,
      status: device.status,
    })),
  })}\n`);
} finally {
  await store.close();
}
