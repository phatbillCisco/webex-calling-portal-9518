const SECRET_KEY = /token|secret|authorization|password|cookie|key/i;

export function writeLog(level, event, fields = {}) {
  const out = {
    ts: new Date().toISOString(),
    level,
    event: typeof event === 'string' ? event.slice(0, 80) : 'log',
  };
  if (fields && typeof fields === 'object') {
    for (const [key, value] of Object.entries(fields)) {
      if (SECRET_KEY.test(key)) continue;
      if (typeof value === 'string') out[key] = value.replace(/[\r\n]/g, ' ').slice(0, 300);
      else if (typeof value === 'number' || typeof value === 'boolean' || value == null) out[key] = value;
    }
  }
  console.log(JSON.stringify(out));
}

export function publicErrorText(error) {
  const message = error instanceof Error ? error.message : '';
  if (!message || message.length > 240 || /bearer|access_token|refresh_token|client_secret|authorization/i.test(message)) {
    return 'Something went wrong.';
  }
  return message.replace(/[\r\n]/g, ' ');
}
