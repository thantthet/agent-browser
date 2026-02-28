import http from 'node:http';
import { WebSocketServer, WebSocket } from 'ws';
import type { BrowserManager, ScreencastFrame } from './browser.js';
import { setScreencastFrameCallback } from './actions.js';

/**
 * Check whether a WebSocket connection origin should be allowed.
 * Allows: no origin (CLI tools), file:// origins, and localhost/loopback origins.
 * Rejects: all other origins (prevents malicious web pages from connecting).
 */
export function isAllowedOrigin(origin: string | undefined): boolean {
  // Allow connections with no origin (non-browser clients like CLI tools)
  if (!origin) {
    return true;
  }
  // Allow localhost/loopback origins (browser-based stream viewers)
  try {
    const url = new URL(origin);
    const host = url.hostname;
    if (host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]') {
      return true;
    }
  } catch {
    // Invalid origin URL - reject
  }
  return false;
}

// Message types for WebSocket communication
export interface FrameMessage {
  type: 'frame';
  data: string; // base64 encoded image
  metadata: {
    offsetTop: number;
    pageScaleFactor: number;
    deviceWidth: number;
    deviceHeight: number;
    scrollOffsetX: number;
    scrollOffsetY: number;
    timestamp?: number;
  };
}

export interface InputMouseMessage {
  type: 'input_mouse';
  eventType: 'mousePressed' | 'mouseReleased' | 'mouseMoved' | 'mouseWheel';
  x: number;
  y: number;
  button?: 'left' | 'right' | 'middle' | 'none';
  clickCount?: number;
  deltaX?: number;
  deltaY?: number;
  modifiers?: number;
}

export interface InputKeyboardMessage {
  type: 'input_keyboard';
  eventType: 'keyDown' | 'keyUp' | 'char';
  key?: string;
  code?: string;
  text?: string;
  modifiers?: number;
}

export interface InputTouchMessage {
  type: 'input_touch';
  eventType: 'touchStart' | 'touchEnd' | 'touchMove' | 'touchCancel';
  touchPoints: Array<{ x: number; y: number; id?: number }>;
  modifiers?: number;
}

export interface StatusMessage {
  type: 'status';
  connected: boolean;
  screencasting: boolean;
  viewportWidth?: number;
  viewportHeight?: number;
}

export interface ErrorMessage {
  type: 'error';
  message: string;
}

export type StreamMessage =
  | FrameMessage
  | InputMouseMessage
  | InputKeyboardMessage
  | InputTouchMessage
  | StatusMessage
  | ErrorMessage;

const VIEWER_HTML = `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>agent-browser stream viewer</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { background: #111; color: #ccc; font-family: monospace; display: flex; flex-direction: column; height: 100vh; }
  #status { padding: 6px 12px; font-size: 13px; background: #222; border-bottom: 1px solid #333; }
  #status .dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px; vertical-align: middle; }
  #status .dot.on { background: #4c4; }
  #status .dot.off { background: #c44; }
  #viewport { flex: 1; display: flex; align-items: center; justify-content: center; overflow: hidden; }
  #frame { max-width: 100%; max-height: 100%; }
</style>
</head>
<body>
<div id="status"><span class="dot off" id="dot"></span><span id="msg">Connecting...</span></div>
<div id="viewport"><img id="frame"></div>
<script>
  var dot = document.getElementById('dot');
  var msg = document.getElementById('msg');
  var frame = document.getElementById('frame');
  var frames = 0;
  var lastFpsTime = performance.now();
  var fps = 0;

  function connect() {
    var ws = new WebSocket('ws://' + location.host);
    ws.onopen = function() {
      dot.className = 'dot on';
      msg.textContent = 'Connected - waiting for frames';
    };
    ws.onmessage = function(e) {
      var data = JSON.parse(e.data);
      if (data.type === 'frame') {
        frame.src = 'data:image/jpeg;base64,' + data.data;
        frames++;
        var now = performance.now();
        if (now - lastFpsTime >= 1000) {
          fps = Math.round(frames * 1000 / (now - lastFpsTime));
          frames = 0;
          lastFpsTime = now;
        }
        var m = data.metadata;
        msg.textContent = m.deviceWidth + 'x' + m.deviceHeight + ' | ' + fps + ' fps';
      }
    };
    ws.onclose = function() {
      dot.className = 'dot off';
      msg.textContent = 'Disconnected - reconnecting...';
      frame.src = '';
      setTimeout(connect, 2000);
    };
    ws.onerror = function() { ws.close(); };
  }
  connect();
</script>
</body>
</html>`;

/**
 * WebSocket server for streaming browser viewport and receiving input
 */
export class StreamServer {
  private httpServer: http.Server | null = null;
  private wss: WebSocketServer | null = null;
  private clients: Set<WebSocket> = new Set();
  private browser: BrowserManager;
  private port: number;
  private isScreencasting: boolean = false;
  private maxFps: number;
  private lastFrameTime: number = 0;
  private pendingFrame: ScreencastFrame | null = null;
  private pendingTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(browser: BrowserManager, port: number = 9223, maxFps: number = 10) {
    this.browser = browser;
    this.port = port;
    this.maxFps = maxFps;
  }

  /**
   * Start the WebSocket server
   */
  start(): Promise<void> {
    return new Promise((resolve, reject) => {
      try {
        // SECURITY: Bind to localhost only to prevent network exposure.
        // The stream server allows direct input injection (mouse, keyboard, touch)
        // which would be a critical security risk if exposed to the network.
        this.httpServer = http.createServer((req, res) => {
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
          res.end(VIEWER_HTML);
        });

        this.wss = new WebSocketServer({
          noServer: true,
          // Security: Reject cross-origin WebSocket connections from untrusted origins.
          // This prevents malicious web pages from connecting and injecting input events.
          // Localhost origins are allowed so browser-based stream viewers can connect.
          verifyClient: (info: { origin: string; secure: boolean; req: http.IncomingMessage }) => {
            if (isAllowedOrigin(info.origin)) {
              return true;
            }
            console.log(`[StreamServer] Rejected connection from origin: ${info.origin}`);
            return false;
          },
        });

        this.httpServer.on('upgrade', (req, socket, head) => {
          const origin = req.headers.origin;
          if (!isAllowedOrigin(origin)) {
            console.log(`[StreamServer] Rejected connection from origin: ${origin}`);
            socket.destroy();
            return;
          }
          this.wss!.handleUpgrade(req, socket, head, (ws) => {
            this.wss!.emit('connection', ws, req);
          });
        });

        this.wss.on('connection', (ws) => {
          this.handleConnection(ws);
        });

        this.wss.on('error', (error) => {
          console.error('[StreamServer] WebSocket error:', error);
          reject(error);
        });

        this.httpServer.listen(this.port, '127.0.0.1', () => {
          console.log(`[StreamServer] Listening on http://127.0.0.1:${this.port}`);

          // Set up the screencast frame callback
          setScreencastFrameCallback((frame) => {
            this.broadcastFrame(frame);
          });

          resolve();
        });

        this.httpServer.on('error', (error) => {
          reject(error);
        });
      } catch (error) {
        reject(error);
      }
    });
  }

  /**
   * Stop the WebSocket server
   */
  async stop(): Promise<void> {
    // Stop screencasting
    if (this.isScreencasting) {
      await this.stopScreencast();
    }

    // Clear pending frame timer
    if (this.pendingTimer) {
      clearTimeout(this.pendingTimer);
      this.pendingTimer = null;
    }
    this.pendingFrame = null;

    // Clear the callback
    setScreencastFrameCallback(null);

    // Close all clients
    for (const client of this.clients) {
      client.close();
    }
    this.clients.clear();

    // Close the servers
    if (this.wss) {
      this.wss.close();
      this.wss = null;
    }
    if (this.httpServer) {
      await new Promise<void>((resolve) => {
        this.httpServer!.close(() => {
          this.httpServer = null;
          resolve();
        });
      });
    }
  }

  /**
   * Handle a new WebSocket connection
   */
  private handleConnection(ws: WebSocket): void {
    console.log('[StreamServer] Client connected');
    this.clients.add(ws);

    // Send initial status
    this.sendStatus(ws);

    // Start screencasting if this is the first client
    if (this.clients.size === 1 && !this.isScreencasting) {
      this.startScreencast().catch((error) => {
        console.error('[StreamServer] Failed to start screencast:', error);
        this.sendError(ws, error.message);
      });
    }

    // Handle messages from client
    ws.on('message', (data) => {
      try {
        const message = JSON.parse(data.toString()) as StreamMessage;
        this.handleMessage(message, ws);
      } catch (error) {
        console.error('[StreamServer] Failed to parse message:', error);
      }
    });

    // Handle client disconnect
    ws.on('close', () => {
      console.log('[StreamServer] Client disconnected');
      this.clients.delete(ws);

      // Stop screencasting if no more clients
      if (this.clients.size === 0 && this.isScreencasting) {
        this.stopScreencast().catch((error) => {
          console.error('[StreamServer] Failed to stop screencast:', error);
        });
      }
    });

    ws.on('error', (error) => {
      console.error('[StreamServer] Client error:', error);
      this.clients.delete(ws);
    });
  }

  /**
   * Handle incoming messages from clients
   */
  private async handleMessage(message: StreamMessage, ws: WebSocket): Promise<void> {
    try {
      switch (message.type) {
        case 'input_mouse':
          await this.browser.injectMouseEvent({
            type: message.eventType,
            x: message.x,
            y: message.y,
            button: message.button,
            clickCount: message.clickCount,
            deltaX: message.deltaX,
            deltaY: message.deltaY,
            modifiers: message.modifiers,
          });
          break;

        case 'input_keyboard':
          await this.browser.injectKeyboardEvent({
            type: message.eventType,
            key: message.key,
            code: message.code,
            text: message.text,
            modifiers: message.modifiers,
          });
          break;

        case 'input_touch':
          await this.browser.injectTouchEvent({
            type: message.eventType,
            touchPoints: message.touchPoints,
            modifiers: message.modifiers,
          });
          break;

        case 'status':
          // Client is requesting status
          this.sendStatus(ws);
          break;
      }
    } catch (error) {
      const errorMessage = error instanceof Error ? error.message : String(error);
      this.sendError(ws, errorMessage);
    }
  }

  /**
   * Broadcast a frame to all connected clients
   */
  private broadcastFrame(frame: ScreencastFrame): void {
    const now = performance.now();
    const minInterval = 1000 / this.maxFps;
    const elapsed = now - this.lastFrameTime;

    if (elapsed < minInterval) {
      // Buffer the frame and schedule a flush for the remaining interval
      this.pendingFrame = frame;
      if (!this.pendingTimer) {
        this.pendingTimer = setTimeout(() => {
          this.pendingTimer = null;
          if (this.pendingFrame) {
            const f = this.pendingFrame;
            this.pendingFrame = null;
            this.emitFrame(f);
          }
        }, minInterval - elapsed);
      }
      return;
    }

    // Clear any pending flush since we're emitting now
    this.pendingFrame = null;
    if (this.pendingTimer) {
      clearTimeout(this.pendingTimer);
      this.pendingTimer = null;
    }

    this.emitFrame(frame);
  }

  private emitFrame(frame: ScreencastFrame): void {
    this.lastFrameTime = performance.now();

    const message: FrameMessage = {
      type: 'frame',
      data: frame.data,
      metadata: frame.metadata,
    };

    const payload = JSON.stringify(message);

    for (const client of this.clients) {
      if (client.readyState === WebSocket.OPEN) {
        client.send(payload);
      }
    }
  }

  /**
   * Send status to a client
   */
  private sendStatus(ws: WebSocket): void {
    let viewportWidth: number | undefined;
    let viewportHeight: number | undefined;

    try {
      const page = this.browser.getPage();
      const viewport = page.viewportSize();
      viewportWidth = viewport?.width;
      viewportHeight = viewport?.height;
    } catch {
      // Browser not launched yet
    }

    const message: StatusMessage = {
      type: 'status',
      connected: true,
      screencasting: this.isScreencasting,
      viewportWidth,
      viewportHeight,
    };

    if (ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(message));
    }
  }

  /**
   * Send an error to a client
   */
  private sendError(ws: WebSocket, errorMessage: string): void {
    const message: ErrorMessage = {
      type: 'error',
      message: errorMessage,
    };

    if (ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(message));
    }
  }

  /**
   * Start screencasting
   */
  private async startScreencast(): Promise<void> {
    // Set flag immediately to prevent race conditions with concurrent calls
    if (this.isScreencasting) return;
    this.isScreencasting = true;

    try {
      // Check if browser is launched
      if (!this.browser.isLaunched()) {
        throw new Error('Browser not launched');
      }

      await this.browser.startScreencast((frame) => this.broadcastFrame(frame), {
        format: 'jpeg',
        quality: 80,
        maxWidth: 1280,
        maxHeight: 720,
        everyNthFrame: 1,
      });

      // Notify all clients
      for (const client of this.clients) {
        this.sendStatus(client);
      }
    } catch (error) {
      // Reset flag on failure so caller can retry
      this.isScreencasting = false;
      throw error;
    }
  }

  /**
   * Stop screencasting
   */
  private async stopScreencast(): Promise<void> {
    if (!this.isScreencasting) return;

    await this.browser.stopScreencast();
    this.isScreencasting = false;

    // Notify all clients
    for (const client of this.clients) {
      this.sendStatus(client);
    }
  }

  /**
   * Get the port the server is running on
   */
  getPort(): number {
    return this.port;
  }

  /**
   * Get the number of connected clients
   */
  getClientCount(): number {
    return this.clients.size;
  }
}
