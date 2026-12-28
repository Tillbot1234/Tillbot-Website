import express from "express";
import { status } from "minecraft-server-util";

const app = express();
const PORT = process.env.PORT || 3000;
const HOST = "Tillbot1234.aternos.me";

app.get("/healthz", (_req, res) => res.json({ ok: true }));

function getText(value) {
  if (typeof value === "string") return value;
  if (Array.isArray(value)) return value.map(getText).join(" ");
  if (value && typeof value === "object") {
    return Object.values(value).map(getText).join(" ");
  }
  return "";
}

app.get("/api/status", async (_req, res) => {
  res.set("Cache-Control", "no-store");
  try {
    const result = await status(HOST, 25565, { timeout: 7000, enableSRV: true });

    // Aternos keeps the domain reachable while the actual server is stopped.
    // In that case its proxy answers the Minecraft ping with an offline MOTD.
    const motd = getText(result.description).replace(/§[0-9a-fk-or]/gi, " ");
    const version = String(result.version?.name ?? "");
    const offlineMessage =
      /server\s+is\s+offline|this\s+server\s+is\s+offline|server\s+offline|start\s+(?:your|the)\s+server/i.test(motd) ||
      /server\s+is\s+offline|server\s+offline/i.test(version);

    if (offlineMessage) {
      return res.json({
        online: false,
        host: HOST,
        players: { online: 0, max: null },
        checkedAt: new Date().toISOString(),
        source: "aternos-offline-motd",
        reason: "Aternos meldet, dass der Server ausgeschaltet ist."
      });
    }

    return res.json({
      online: true,
      host: HOST,
      players: {
        online: result.players.online,
        max: result.players.max
      },
      version,
      motd,
      checkedAt: new Date().toISOString(),
      source: "minecraft-java-ping"
    });
  } catch (_error) {
    return res.json({
      online: false,
      host: HOST,
      players: { online: 0, max: null },
      checkedAt: new Date().toISOString(),
      source: "minecraft-java-ping",
      reason: "Server antwortet nicht auf den Minecraft-Ping."
    });
  }
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`TILLBOT status API listening on ${PORT}`);
});
