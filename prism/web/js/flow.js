/* Pipeline flow animation.
   Each alert becomes a particle travelling the rail left to right. Gated
   alerts visibly drop out at the gate node, so the cost-control behaviour is
   something you watch rather than something you read in a stat tile. */

const SEV_COLOR = {
  info: '#9c9c9c', low: '#0aac23', medium: '#fbb315',
  high: '#f18a59', critical: '#dc3c3d',
};

const STAGES = [
  { key: 'ingest',    label: 'INGEST' },
  { key: 'normalize', label: 'NORMALIZE' },
  { key: 'gate',      label: 'SCORE / GATE' },
  { key: 'llm',       label: 'LLM TRIAGE' },
  { key: 'clamp',     label: 'SAFETY CLAMP' },
  { key: 'publish',   label: 'PUBLISHED' },
];

export class FlowCanvas {
  constructor(canvas) {
    this.c = canvas;
    this.ctx = canvas.getContext('2d');
    this.particles = [];
    this.pulses = STAGES.map(() => 0);
    this.reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    this.last = performance.now();
    this._resize();
    window.addEventListener('resize', () => this._resize());
    requestAnimationFrame((t) => this._frame(t));
  }

  _resize() {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const r = this.c.getBoundingClientRect();
    this.w = r.width || 900;
    this.h = r.height || 164;
    this.c.width = Math.round(this.w * dpr);
    this.c.height = Math.round(this.h * dpr);
    this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    this.padL = 74;
    this.padR = 74;
    this.railY = Math.round(this.h * 0.47);
  }

  stageX(i) {
    const span = this.w - this.padL - this.padR;
    return this.padL + (span * i) / (STAGES.length - 1);
  }

  /* called for every alert the pipeline publishes */
  add(alert) {
    if (this.particles.length > 220) this.particles.shift();
    const gated = alert.llm_eligible === false;
    const clamped = /PIPELINE SAFETY CLAMP/.test(alert.reasoning || '');
    this.particles.push({
      t: 0,
      speed: this.reduced ? 0.9 : 0.16 + Math.random() * 0.05,
      color: SEV_COLOR[alert.severity] || SEV_COLOR.info,
      r: alert.severity === 'critical' ? 4.2 : alert.severity === 'high' ? 3.6 : 2.9,
      gated,
      clamped,
      injected: (alert.injection || []).length > 0,
      cached: !!(alert.meta && alert.meta.cached),
      drop: 0,
      wob: Math.random() * Math.PI * 2,
      dead: false,
    });
  }

  _frame(now) {
    const dt = Math.min((now - this.last) / 1000, 0.05);
    this.last = now;
    this._update(dt);
    this._draw(now);
    requestAnimationFrame((t) => this._frame(t));
  }

  _update(dt) {
    const gateT = 2 / (STAGES.length - 1);      // index 2 -> gate
    const clampT = 4 / (STAGES.length - 1);     // index 4 -> clamp
    for (const p of this.particles) {
      const prev = p.t;
      p.t += p.speed * dt;
      // light up a node as a particle crosses it
      for (let i = 0; i < STAGES.length; i++) {
        const st = i / (STAGES.length - 1);
        if (prev < st && p.t >= st) {
          if (i === 3 && p.gated) continue;
          this.pulses[i] = 1;
        }
      }
      if (p.gated && p.t > gateT) p.drop += dt * (0.5 + p.drop * 2.4);
      if (p.clamped && Math.abs(p.t - clampT) < 0.02) p.flash = 1;
      if (p.flash) p.flash = Math.max(0, p.flash - dt * 1.6);
      if (p.t > 1.04 || p.drop > 1.2) p.dead = true;
    }
    this.particles = this.particles.filter((p) => !p.dead);
    this.pulses = this.pulses.map((v) => Math.max(0, v - dt * 2.1));
  }

  _draw(now) {
    const { ctx, w, h } = this;
    ctx.clearRect(0, 0, w, h);
    const y = this.railY;

    // rail
    ctx.strokeStyle = 'rgba(255,255,255,0.09)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(this.padL, y);
    ctx.lineTo(w - this.padR, y);
    ctx.stroke();

    // gate drop-off chute, drawn faintly so dropped particles have somewhere to go
    const gx = this.stageX(2);
    ctx.strokeStyle = 'rgba(255,255,255,0.055)';
    ctx.setLineDash([2, 4]);
    ctx.beginPath();
    ctx.moveTo(gx, y + 7);
    ctx.lineTo(gx, h - 16);
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.fillStyle = 'rgba(156,156,156,0.4)';
    ctx.font = '9px ui-monospace, monospace';
    ctx.textAlign = 'left';
    ctx.fillText('AUTO-CLOSED', gx + 7, h - 16);

    // stage nodes
    for (let i = 0; i < STAGES.length; i++) {
      const x = this.stageX(i);
      const pulse = this.pulses[i];

      if (pulse > 0) {
        ctx.beginPath();
        ctx.arc(x, y, 6 + pulse * 13, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(0,168,136,${0.17 * pulse})`;
        ctx.fill();
      }
      ctx.beginPath();
      ctx.arc(x, y, 5.5, 0, Math.PI * 2);
      ctx.fillStyle = '#191919';
      ctx.fill();
      ctx.lineWidth = 1.4;
      ctx.strokeStyle = pulse > 0
        ? `rgba(0,168,136,${0.45 + 0.55 * pulse})`
        : 'rgba(255,255,255,0.26)';
      ctx.stroke();

      ctx.fillStyle = pulse > 0.25 ? 'rgba(239,239,239,0.9)' : 'rgba(156,156,156,0.62)';
      ctx.font = '9.5px ui-monospace, monospace';
      ctx.textAlign = 'center';
      ctx.fillText(STAGES[i].label, x, y + 26);
    }

    // particles
    for (const p of this.particles) {
      const x = this.padL + (w - this.padL - this.padR) * Math.min(p.t, 1);
      const wob = Math.sin(now / 420 + p.wob) * 2.1;
      const py = y + wob + p.drop * (h - y - 22);
      const fade = p.gated ? Math.max(0, 1 - p.drop / 1.1) : 1;

      // comet trail
      const grad = ctx.createLinearGradient(x - 24, py, x, py);
      grad.addColorStop(0, 'rgba(0,0,0,0)');
      grad.addColorStop(1, this._rgba(p.color, 0.3 * fade));
      ctx.strokeStyle = grad;
      ctx.lineWidth = p.r * 0.85;
      ctx.lineCap = 'round';
      ctx.beginPath();
      ctx.moveTo(x - 24, py - wob * 0.4);
      ctx.lineTo(x, py);
      ctx.stroke();

      if (p.injected) {
        ctx.beginPath();
        ctx.arc(x, py, p.r + 4.5 + Math.sin(now / 150) * 1.3, 0, Math.PI * 2);
        ctx.strokeStyle = this._rgba('#dc3c3d', 0.55 * fade);
        ctx.lineWidth = 1;
        ctx.stroke();
      }
      if (p.flash) {
        ctx.beginPath();
        ctx.arc(x, py, p.r + 10 * (1 - p.flash), 0, Math.PI * 2);
        ctx.strokeStyle = this._rgba('#00a888', p.flash * 0.8);
        ctx.lineWidth = 1.5;
        ctx.stroke();
      }

      ctx.beginPath();
      ctx.arc(x, py, p.r, 0, Math.PI * 2);
      ctx.fillStyle = this._rgba(p.color, fade);
      ctx.fill();
      if (p.cached) {
        ctx.strokeStyle = this._rgba('#efefef', 0.5 * fade);
        ctx.lineWidth = 0.9;
        ctx.stroke();
      }
    }
  }

  _rgba(hex, a) {
    const n = parseInt(hex.slice(1), 16);
    return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${a})`;
  }
}
