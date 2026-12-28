import express from "express";
import { status } from "minecraft-server-util";

const app = express();
const PORT = process.env.PORT || 3000;
const HOST = "Tillbot1234.aternos.me";

app.get("/healthz", (_req, res) => res.json({ ok: true }));

app.get("/api/status", async (_req, res) => {
  try {
    const result = await status(HOST, 25565, { timeout: 7000, enableSRV: true });
    res.set("Cache-Control", "no-store");
    res.json({
      online: true,
      host: HOST,
      players: {
        online: result.players.online,
        max: result.players.max
      },
      version: result.version.name,
      checkedAt: new Date().toISOString(),
      source: "minecraft-java-ping"
    });
  } catch (error) {
    res.set("Cache-Control", "no-store");
    res.json({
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
