export default function Home() {
  return (
    <main style={{ fontFamily: "ui-monospace, Menlo, monospace", padding: 24 }}>
      <h1>AAS Next.js Starter</h1>
      <p>This template is built for agent-facing API surfaces, not human UX.</p>
      <ul>
        <li>Discovery: <code>/.well-known/aas.json</code></li>
        <li>Handshake: <code>/.well-known/aas-handshake.json</code></li>
        <li>Low-risk operation: <code>POST /api/v1/tasks</code></li>
        <li>High-risk operation: <code>DELETE /api/v1/accounts/:accountId</code></li>
      </ul>
    </main>
  );
}
