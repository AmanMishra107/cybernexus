// Authenticated org-scoped Server-Sent Events (SSE) hub for real-time updates
const clients = new Map(); // orgId -> Set<{ send, close }>

export function subscribe(orgId, client) {
  if (!orgId) return () => {};
  let set = clients.get(orgId);
  if (!set) {
    set = new Set();
    clients.set(orgId, set);
  }
  set.add(client);
  return () => {
    set.delete(client);
    if (!set.size) clients.delete(orgId);
  };
}

export function publish(orgId, event, payload = {}) {
  const targets = clients.get(orgId);
  if (!targets?.size) return 0;
  const frame = `event: ${event}\ndata: ${JSON.stringify({ ...payload, ts: Date.now() })}\n\n`;
  let sent = 0;
  for (const client of targets) {
    try {
      client.send(frame);
      sent++;
    } catch {
      targets.delete(client);
    }
  }
  return sent;
}

export function connectionCount(orgId) {
  if (orgId) return clients.get(orgId)?.size || 0;
  let total = 0;
  for (const set of clients.values()) total += set.size;
  return total;
}

export function createSseStream(orgId, onClose) {
  const encoder = new TextEncoder();
  let unsubscribe = () => {};
  let heartbeat;
  const stream = new ReadableStream({
    start(controller) {
      const client = {
        send: (chunk) => controller.enqueue(encoder.encode(chunk)),
        close: () => {
          try { controller.close(); } catch {}
        },
      };
      unsubscribe = subscribe(orgId, client);
      client.send(`event: connected\ndata: ${JSON.stringify({ ok: true, ts: Date.now() })}\n\n`);
      heartbeat = setInterval(() => {
        try {
          client.send(`: ping ${Date.now()}\n\n`);
        } catch {
          clearInterval(heartbeat);
          unsubscribe();
        }
      }, 25000);
    },
    cancel() {
      clearInterval(heartbeat);
      unsubscribe();
      onClose?.();
    },
  });
  return new Response(stream, {
    status: 200,
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    },
  });
}
