import { appendFileSync, chmodSync, unlinkSync } from "node:fs";
import net from "node:net";
import { join } from "node:path";
const REFRESH_MARGIN_SECS = 120;
class LocalCredd {
  socketPath;
  logPath;
  server = null;
  awsCurrent = null;
  awsRefresh;
  awsOnRefreshed;
  inflightAws = null;
  closed = false;
  requestTimeoutMs;
  responseTimeoutMs;
  constructor(sessionDir, aws, options = {}) {
    this.socketPath = join(sessionDir, "credd.sock");
    this.logPath = join(sessionDir, "wrapper.log");
    if (aws && !("initial" in aws) && !("refresh" in aws) && ("requestTimeoutMs" in aws || "responseTimeoutMs" in aws)) {
      options = aws;
      aws = void 0;
    }
    this.requestTimeoutMs = options.requestTimeoutMs ?? 5e3;
    this.responseTimeoutMs = options.responseTimeoutMs ?? 35e3;
    if (aws) {
      this.awsCurrent = aws.initial;
      this.awsRefresh = aws.refresh;
      this.awsOnRefreshed = aws.onRefreshed;
    }
  }
  log(message) {
    try {
      appendFileSync(this.logPath, `${(/* @__PURE__ */ new Date()).toISOString()} [credd] ${message}
`, {
        mode: 384
      });
    } catch {
    }
  }
  async getAwsCredentials() {
    if (!this.awsCurrent) {
      throw new Error("no AWS credentials configured for this session");
    }
    const nowSec = Math.floor(Date.now() / 1e3);
    const needsRefresh = this.awsCurrent.expiresAt - REFRESH_MARGIN_SECS <= nowSec;
    if (needsRefresh && this.awsRefresh) {
      if (!this.inflightAws) {
        const refreshFn = this.awsRefresh;
        this.inflightAws = refreshFn().then((next) => {
          this.awsCurrent = next;
          this.awsOnRefreshed?.(next);
          this.log(`refreshed AWS creds (exp=${new Date(next.expiresAt * 1e3).toISOString()})`);
          return next;
        }).finally(() => {
          this.inflightAws = null;
        });
      }
      return this.inflightAws;
    }
    if (this.awsCurrent.expiresAt <= nowSec) {
      throw new Error("AWS session credentials have expired and cannot be refreshed");
    }
    return this.awsCurrent;
  }
  async start() {
    await new Promise((resolve, reject) => {
      const server = net.createServer({ allowHalfOpen: true }, (socket) => {
        let chunks = [];
        let receivedBytes = 0;
        let destroyed = false;
        const destroyNow = () => {
          if (destroyed) return;
          destroyed = true;
          chunks = [];
          socket.destroy();
        };
        socket.on("error", () => {
        });
        socket.on("timeout", destroyNow);
        socket.setTimeout(this.requestTimeoutMs);
        socket.on("data", (chunk) => {
          if (destroyed) return;
          const bytes = Buffer.isBuffer(chunk) ? chunk.length : Buffer.byteLength(chunk);
          if (receivedBytes + bytes > 256) {
            destroyNow();
            return;
          }
          receivedBytes += bytes;
          chunks.push(chunk);
        });
        socket.on("end", async () => {
          if (destroyed) return;
          if (this.closed) {
            socket.end(JSON.stringify({ error: "session closed" }));
            return;
          }
          socket.setTimeout(this.responseTimeoutMs);
          const req = Buffer.concat(chunks).toString("utf8");
          const kind = req.trim() || "aws";
          try {
            if (kind === "aws") {
              const creds = await this.getAwsCredentials();
              if (!destroyed) {
                socket.end(
                  JSON.stringify({
                    Version: 1,
                    AccessKeyId: creds.accessKeyId,
                    SecretAccessKey: creds.secretAccessKey,
                    SessionToken: creds.sessionToken,
                    Expiration: new Date(creds.expiresAt * 1e3).toISOString()
                  })
                );
              }
            } else {
              socket.end(JSON.stringify({ error: `unknown credential kind "${kind}"` }));
            }
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            this.log(`request "${kind}" failed: ${msg}`);
            if (!destroyed) {
              socket.end(JSON.stringify({ error: msg }));
            }
          }
        });
      });
      server.maxConnections = 32;
      server.once("error", reject);
      server.listen(this.socketPath, () => {
        try {
          chmodSync(this.socketPath, 384);
        } catch {
        }
        this.server = server;
        this.log(`listening on ${this.socketPath}`);
        resolve();
      });
    });
  }
  stop() {
    this.closed = true;
    if (this.server) {
      try {
        this.server.close();
      } catch {
      }
      this.server = null;
    }
    try {
      unlinkSync(this.socketPath);
    } catch {
    }
  }
}
export {
  LocalCredd
};
