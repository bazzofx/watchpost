// Orthographic Earth in titanium and carbon, with crimson telemetry. Bearings are geographic degrees.
// The overlay uses the same world vectors and camera basis as the WebGL sphere.
import { observeCanvasSize } from "./canvas-size.js";

// Unit vectors are shared by the camera, geographic marks and great-circle routes.
class Vector3 {
  constructor(x = 0, y = 0, z = 0) { this.set(x, y, z); }
  set(x, y, z) { this.x = x; this.y = y; this.z = z; return this; }
  copy(v) { return this.set(v.x, v.y, v.z); }
  clone() { return new Vector3(this.x, this.y, this.z); }
  dot(v) { return this.x * v.x + this.y * v.y + this.z * v.z; }
  length() { return Math.hypot(this.x, this.y, this.z); }
  distanceTo(v) { return Math.hypot(this.x - v.x, this.y - v.y, this.z - v.z); }
  multiplyScalar(k) { return this.set(this.x * k, this.y * k, this.z * k); }
  normalize() { return this.multiplyScalar(1 / this.length()); }
  addScaledVector(v, k) { return this.set(this.x + v.x*k, this.y + v.y*k, this.z + v.z*k); }
  crossVectors(a, b) { return this.set(a.y*b.z - a.z*b.y, a.z*b.x - a.x*b.z, a.x*b.y - a.y*b.x); }
}
const RAD = Math.PI / 180;
// Every route is crimson; severity stays on the side list.
const CRIMSON = "#ff2e3b", CRIMSON_MID = "#dc2626";

export function position({ lon, lat }) {
  const c = Math.cos(lat * RAD);
  return new Vector3(c * Math.cos(lon * RAD), Math.sin(lat * RAD), -c * Math.sin(lon * RAD));
}

// Sample the shortest great circle, lifting the beam above the surface.
export function track(from, to) {
  const a = position(from), b = position(to);
  const angle = Math.acos(Math.max(-1, Math.min(1, a.dot(b))));
  const tangent = b.clone().addScaledVector(a, -a.dot(b));
  if (tangent.dot(tangent) < 1e-10) tangent.crossVectors(a, Math.abs(a.y) < .9 ? new Vector3(0, 1, 0) : new Vector3(1, 0, 0));
  tangent.normalize();
  return Array.from({ length: 65 }, (_, i) => {
    const t = i / 64;
    return a.clone().multiplyScalar(Math.cos(t * angle)).addScaledVector(tangent, Math.sin(t * angle))
      .multiplyScalar(1.006 + .12 * Math.min(1, angle) * Math.sin(Math.PI * t));
  });
}

// Point at a great-circle distance (radians) and bearing (degrees) from a location.
function destination(from, bearing, angle) {
  const p1 = from.lat * RAD, l1 = from.lon * RAD, b = bearing * RAD;
  const p2 = Math.asin(Math.sin(p1) * Math.cos(angle) + Math.cos(p1) * Math.sin(angle) * Math.cos(b));
  const l2 = l1 + Math.atan2(Math.sin(b) * Math.sin(angle) * Math.cos(p1), Math.cos(angle) - Math.sin(p1) * Math.sin(p2));
  return { lat: p2 / RAD, lon: l2 / RAD };
}

// Fine 10 degree graticule; every 30 degrees is a major line, the equator is brightest.
const graticule = [];
for (let lon = -180; lon < 180; lon += 10)
  graticule.push({ rank: lon % 30 ? 0 : 1, line: Array.from({ length: 61 }, (_, i) => position({ lon, lat: -80 + i * 160 / 60 })) });
for (let lat = -80; lat <= 80; lat += 10)
  graticule.push({ rank: lat === 0 ? 2 : lat % 30 ? 0 : 1, line: Array.from({ length: 121 }, (_, i) => position({ lon: -180 + i * 3, lat })) });
const RINGS_KM = [1000, 2500, 5000];
// A fixed starfield (the same every load). It drifts slightly with the camera, so it reads as far away.
const SPIN_SECONDS = 72;  // one turn, until Admin > UI says otherwise
const stars = (() => {
  let seed = 7;
  const next = () => (seed = seed * 16807 % 2147483647) / 2147483647;
  return Array.from({ length: 320 }, () => {
    const x = next(), y = next(), depth = next();
    return { x, y, r: depth > .97 ? 1.6 : depth > .8 ? 1.1 : .6, alpha: .25 + next() * .55, beat: next() * 6.283,
      drift: .5 + depth };
  });
})();
const ease = t => t < .5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;

// Orthographic projection. The fragment and route overlay share the camera basis.
// A four-vertex quad covers the Earth; each pixel resolves its own latitude and longitude.
function earthSurface(gl, maps) {
  const program = gl.createProgram();
  function attach(type, source) {
    const shader = gl.createShader(type);
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    gl.attachShader(program, shader);
    gl.deleteShader(shader);
  }
  const atmosphereRadius = 1.035;
  attach(gl.VERTEX_SHADER, `#version 300 es
    uniform vec2 extent;
    out vec2 disc;
    void main() {
      disc = ${atmosphereRadius} * vec2((gl_VertexID % 2) * 2 - 1, (gl_VertexID / 2) * 2 - 1);
      gl_Position = vec4(disc * extent, 0., 1.);
    }`);
  // The surface map holds east and north terrain slopes (red, green) and an ocean mask (blue).
  // The night map supplies city lights. Everything else is procedural.
  attach(gl.FRAGMENT_SHADER, `#version 300 es
    precision highp float;
    uniform mat3 basis;
    uniform sampler2D surfaceMap;
    uniform sampler2D nightMap;
    uniform float weave;  // carbon cells per globe radius
    in vec2 disc;
    out vec4 pixel;

    // The key light is fixed to the camera, so the shadowed side stays put while the globe turns.
    const vec3 KEY = vec3(-.46, .50, .733);

    float hash(vec3 p) {
      p = fract(p * .3183099 + .1);
      p *= 17.;
      return fract(p.x * p.y * p.z * (p.x + p.y + p.z));
    }
    // One 2x2 twill: neighbouring cells run their fibres at right angles.
    float twill(vec2 p) {
      vec2 cell = floor(p), f = fract(p);
      return sin(3.14159265 * (mod(cell.x + cell.y, 2.) < .5 ? f.y : f.x));
    }
    float carbon(vec3 n) {
      vec3 w = pow(abs(n), vec3(8.));
      w /= w.x + w.y + w.z;
      vec3 p = n * weave;
      float v = dot(w, vec3(twill(p.yz), twill(p.xz), twill(p.xy)));
      vec3 step = fwidth(p);
      // Fade to the mean before the cells get smaller than a few pixels.
      return mix(.637, v, 1. - smoothstep(.3, .7, max(step.x, max(step.y, step.z))));
    }

    void main() {
      const float outer2 = ${atmosphereRadius} * ${atmosphereRadius};
      float d = dot(disc, disc);
      if (d >= outer2) discard;
      float z = sqrt(max(0., 1. - d));
      vec3 view = vec3(disc, z);
      vec3 n = basis * view;
      vec2 uv = vec2(atan(-n.z, n.x) / 6.2831853 + .5, asin(clamp(n.y,-1.,1.)) / 3.14159265 + .5);
      vec2 dx = dFdx(uv), dy = dFdy(uv);
      float coverage = clamp((1. - d) / max(fwidth(d), .00001), 0., 1.);

      // Cool grey atmosphere outside the limb, stronger on the lit side.
      float side = dot(disc / max(sqrt(d), .0001), normalize(KEY.xy)) * .5 + .5;
      float fade = clamp((outer2 - d) / (outer2 - 1.), 0., 1.);
      float air = mix(.07, .26, side) * fade * fade;
      vec4 halo = vec4(vec3(.56, .60, .67) * air, air);
      if (d >= 1.) { pixel = halo; return; }

      dx.x -= round(dx.x); dy.x -= round(dy.x);
      vec3 terrain = textureGrad(surfaceMap, uv, dx, dy).rgb;
      float ocean = terrain.b;
      float aa = max(fwidth(ocean), .0001);
      float land = 1. - smoothstep(.5 - aa, .5 + aa, ocean);
      float coast = 1. - smoothstep(.5, 1.6, abs(ocean - .5) / aa);

      float lambert = max(dot(view, KEY), 0.);

      // Matte obsidian ocean: #07080a to #0e1014.
      vec3 sea = mix(vec3(.027, .031, .039), vec3(.055, .063, .078), lambert * lambert);

      // Gunmetal continents: #1e2229 to #3a404a, lifted by relief.
      vec2 slope = terrain.rg * 2. - 1.;
      float c = max(length(n.xz), .0001);
      vec3 east = vec3(n.z, 0., -n.x) / c, north = cross(n, east), key = basis * KEY;
      float relief = -(slope.x * dot(key, east) + slope.y * dot(key, north));
      float height = clamp(lambert * .78 + relief * 1.8 + length(slope) * .9, 0., 1.);
      vec3 metal = mix(vec3(.118, .133, .161), vec3(.227, .251, .290), height);
      float fine = 1. - smoothstep(.2, .6, length(fwidth(n * weave * 2.)));
      float grain = (hash(floor(n * weave * 2.)) - .5) * fine;
      metal *= 1. + (carbon(n) - .637) * .42 + grain * .16;
      metal += vec3(.42, .447, .502) * clamp(relief * 1.4, 0., .22);

      vec3 color = mix(sea, metal, land);

      // City light speckles: desaturated warm silver, no bloom.
      float city = smoothstep(.20, .80, textureGrad(nightMap, uv, dx, dy).r);
      color += vec3(.72, .70, .66) * city * land * (.78 + grain * .6);

      color = mix(color, vec3(.42, .447, .502), coast * .55);                    // #6b7280 coastline

      // Soft vignette over the shadowed hemisphere, then the titanium Fresnel rim.
      float lit = dot(view, KEY);
      color *= mix(.48, 1., smoothstep(-.15, .8, lit));
      float rim = pow(1. - z, 3.);
      color += vec3(.47, .51, .58) * rim * mix(.20, .62, smoothstep(-.35, .75, lit));

      pixel = vec4(color, 1.) * coverage + halo * (1. - coverage);
    }`);
  gl.linkProgram(program);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) throw Error("Earth shader unavailable");
  gl.useProgram(program);
  const extent = gl.getUniformLocation(program, "extent"), basis = gl.getUniformLocation(program, "basis");
  const weave = gl.getUniformLocation(program, "weave");
  const axes = new Float32Array(9);
  gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, true);
  const textures = ["surfaceMap", "nightMap"].map((name, unit) => {
    gl.activeTexture(gl.TEXTURE0 + unit);
    gl.bindTexture(gl.TEXTURE_2D, gl.createTexture());
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
    gl.uniform1i(gl.getUniformLocation(program, name), unit);
    return unit;
  });
  function upload(images) {
    for (const unit of textures) {
      gl.activeTexture(gl.TEXTURE0 + unit);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGB, gl.RGB, gl.UNSIGNED_BYTE, images[unit]);
      gl.generateMipmap(gl.TEXTURE_2D);
    }
  }
  upload(maps);
  return {
    upload,
    draw(radius, width, height, right, up, forward) {
      gl.viewport(0, 0, gl.drawingBufferWidth, gl.drawingBufferHeight);
      gl.clear(gl.COLOR_BUFFER_BIT);
      gl.uniform2f(extent, 2 * radius / width, 2 * radius / height);
      // Cells stay about four pixels wide; steps of two keep the pattern still while zooming.
      gl.uniform1f(weave, 80 * 2 ** Math.round(Math.log2(Math.max(1, radius) / 320)));
      axes.set([right.x, right.y, right.z, up.x, up.y, up.z, forward.x, forward.y, forward.z]);
      gl.uniformMatrix3fv(basis, false, axes);
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
    },
  };
}

export async function createOrbit(stage, gl, { select, drag, lost, overheadChanged = () => {}, signal, progress = () => {} }) {
  const surface = gl.canvas;
  const overlay = document.createElement("canvas");
  surface.className = "orbit-surface";
  overlay.className = "orbit-beams";
  overlay.title = "Drag to rotate · Ctrl or ⌘ + scroll, or pinch, to zoom · Double-click to fit";
  for (const c of [surface, overlay]) c.setAttribute("aria-hidden", "true");
  // An abort (unmount or a stalled load) rejects the wait instead of leaving it pending.
  function loadImage(name) {
    const img = new Image();
    img.src = `/images/textures/${name}.webp`;
    return new Promise((resolve, reject) => {
      const stop = () => reject(signal.reason);
      if (signal.aborted) return stop();
      signal.addEventListener("abort", stop, { once: true });
      img.decode().then(() => { progress(); resolve(img); }, reject)
        .finally(() => signal.removeEventListener("abort", stop));
    });
  }
  // Terrain stops at 2048 pixels; the lights have a 4096 level for close views.
  const loadMaps = size => Promise.all([
    loadImage(`earth-surface-${Math.min(size, 2048)}`), loadImage(`earth-night-${size}`)]);
  try {
    const maps = await loadMaps(1024);
    signal.throwIfAborted();
    if (gl.isContextLost()) throw Error("WebGL context lost");
    return build(earthSurface(gl, maps));
  } catch (error) {
    gl.getExtension("WEBGL_lose_context")?.loseContext();
    throw error;
  }

  function build(earth) {
    const ctx = overlay.getContext("2d");
    const listeners = new AbortController();
    const on = (node, type, fn, options) => node.addEventListener(type, fn, { signal: listeners.signal, ...options });
    // The page keeps the wheel until the globe is engaged (clicked or tapped) or Ctrl/Cmd is held.
    const wheelHint = document.createElement("div");
    wheelHint.className = "orbit-wheel-hint";
    wheelHint.setAttribute("aria-hidden", "true");
    wheelHint.textContent = `${/Mac|iPhone|iPad/.test(navigator.platform) ? "⌘" : "Ctrl"} + scroll to zoom, or click the globe first`;
    stage.prepend(surface, overlay, wheelHint);
    let width, height, radius, cx, cy;
    let lon = -17, lat = 31, flight = null, gesture = null, selected = null;
    let zoom = 1.18, targetZoom = zoom, reduced = false;
    let active = false, running = true, turning = true, raf = 0, previous = 0, phase = 0;
    let atlasSize = 1024, refining = false, wantedAtlas = 1024;
    let engaged = false, hintTimer = 0, tactical = false;
    let routes = [], flashes = [], target = null, hq = null, rings = [], hits = [];
    const bearing = stage.querySelector(".orbit-bearing");
    const forward = new Vector3(), right = new Vector3(), up = new Vector3();

    // The globe covers roughly a third of an equirectangular atlas at fit.
    // Request the next level only when the physical pixel footprint calls for it.
    const maxAtlas = Math.min(4096, gl.getParameter(gl.MAX_TEXTURE_SIZE));
    async function refine() {
      const size = wantedAtlas;
      refining = true;
      atlasSize = size;
      try {
        const maps = await loadMaps(size);
        if (!signal.aborted && !listeners.signal.aborted) {
          earth.upload(maps);
          invalidate();
        }
      } catch { /* Keep the available maps when optional detail fails. */ }
      finally { refining = false; }
    }

    function projectCamera() {
      radius = Math.min(width, height) * .445 * zoom;
      const footprint = radius * 2 * Math.PI * surface.width / width;
      wantedAtlas = navigator.connection?.saveData ? 1024 :
        Math.min(maxAtlas, footprint > 2600 ? 4096 : footprint > 1024 ? 2048 : 1024);
    }

    function resize(w, h, dpr) {
      width = w; height = h;
      cx = width * .5; cy = height * .5;
      surface.width = overlay.width = Math.round(width * dpr);
      surface.height = overlay.height = Math.round(height * dpr);
      ctx.setTransform(overlay.width / width, 0, 0, overlay.height / height, 0, 0);
      projectCamera();
      invalidate();
    }

    function project(v) {
      const x = v.dot(right), y = v.dot(up);
      return { x: cx + radius * x, y: cy - radius * y, visible: v.dot(forward) >= 0 || x*x + y*y > 1.001 };
    }
    function dot(x, y, r, color) {
      ctx.beginPath(); ctx.arc(x, y, r, 0, 2*Math.PI); ctx.fillStyle = color; ctx.fill();
    }
    // Lines that lie on the surface: only the near hemisphere is drawn.
    function surfaceLine(line) {
      ctx.beginPath();
      let pen = false;
      for (const v of line) {
        const front = v.dot(forward) > .015;
        if (front) {
          const x = cx + radius * v.dot(right), y = cy - radius * v.dot(up);
          if (pen) ctx.lineTo(x, y); else ctx.moveTo(x, y);
        }
        pen = front;
      }
      ctx.stroke();
    }
    function drawStars() {
      const clear = (radius + 26) ** 2;  // keep the globe and its compass bezel clean
      ctx.fillStyle = "#dbe6ff";
      for (const s of stars) {
        const x = ((s.x * width - lon * s.drift) % width + width) % width;
        const y = ((s.y * height + lat * s.drift) % height + height) % height;
        if ((x - cx) ** 2 + (y - cy) ** 2 < clear) continue;
        ctx.globalAlpha = s.alpha * (.8 + .2 * Math.sin(phase * 1.6 + s.beat));
        ctx.beginPath(); ctx.arc(x, y, s.r, 0, 2*Math.PI); ctx.fill();
      }
      ctx.globalAlpha = 1;
    }
    function drawGrid() {
      ctx.lineWidth = 1;
      const boost = tactical ? 1.6 : 1;
      for (const g of graticule) {
        ctx.strokeStyle = `rgba(148,163,184,${[.08, .11, .14][g.rank] * boost})`;
        surfaceLine(g.line);
      }
      if (!tactical || !hq) return;
      // Range rings around the protected site, as on an overhead tactical display.
      ctx.setLineDash([3, 4]);
      ctx.strokeStyle = "rgba(203,213,225,.38)";
      rings.forEach(r => surfaceLine(r.line));
      ctx.setLineDash([]);
      ctx.font = "500 10px ui-monospace, Menlo, monospace";
      ctx.fillStyle = "rgba(214,221,230,.78)";
      for (const r of rings) {
        if (r.label.dot(forward) <= .05) continue;
        const p = project(r.label);
        ctx.fillText(`${r.km.toLocaleString("en-US")} km`, p.x + 4, p.y - 3);
      }
    }
    // Compass bezel around the limb and a faint aim reticle at the view center.
    function drawHud() {
      ctx.strokeStyle = "rgba(148,163,184,.26)";
      ctx.lineWidth = 1;
      if (radius * 2 < Math.min(width, height) * 1.02) {
        ctx.beginPath();
        for (let a = 0; a < 360; a += 5) {
          const t = a * RAD, major = a % 30 === 0;
          const r0 = radius + 7, r1 = r0 + (major ? 7 : 3);
          ctx.moveTo(cx + r0 * Math.sin(t), cy - r0 * Math.cos(t));
          ctx.lineTo(cx + r1 * Math.sin(t), cy - r1 * Math.cos(t));
        }
        ctx.stroke();
        ctx.font = "600 9px ui-monospace, Menlo, monospace";
        ctx.fillStyle = "rgba(203,213,225,.6)";
        ctx.fillText("N", cx - 3, cy - radius - 18);
      }
      const g = 5, l = 13;
      ctx.strokeStyle = tactical ? "rgba(203,213,225,.6)" : "rgba(148,163,184,.28)";
      ctx.beginPath();
      for (const [dx, dy] of [[1,0],[-1,0],[0,1],[0,-1]]) {
        ctx.moveTo(cx + dx*g, cy + dy*g); ctx.lineTo(cx + dx*l, cy + dy*l);
      }
      ctx.stroke();
      if (tactical) {
        ctx.beginPath(); ctx.arc(cx, cy, 22, 0, 2*Math.PI); ctx.stroke();
      }
    }
    function beam(route, index, progress) {
      const points = route.path.map(project);
      const dim = selected && route.city !== selected;
      const strength = dim ? .25 : 1;
      ctx.beginPath();
      let pen = false;
      for (const p of points) {
        if (p.visible) {
          if (pen) ctx.lineTo(p.x, p.y); else ctx.moveTo(p.x, p.y);
        }
        pen = p.visible;
      }
      ctx.lineCap = "round";
      const stroke = (color, width, alpha) => {
        ctx.strokeStyle = color; ctx.lineWidth = width; ctx.globalAlpha = alpha * strength; ctx.stroke();
      };
      // Soft additive glow, the mid-tone body, then a tight bright core.
      ctx.globalCompositeOperation = "lighter";
      stroke(CRIMSON_MID, route.weight + 9, .08);
      stroke(CRIMSON_MID, route.weight + 4, .17);
      ctx.globalCompositeOperation = "source-over";
      stroke(CRIMSON_MID, route.weight + .7, route.live ? .7 : .92);
      stroke(CRIMSON, Math.max(.9, route.weight * .6), 1);
      // Dashes drift from the source to the target.
      ctx.globalCompositeOperation = "lighter";
      ctx.setLineDash([9, 19]);
      ctx.lineDashOffset = -((phase * 36 + index * 11) % 28);
      stroke("#ff6b73", Math.max(1, route.weight * .7), .7);
      ctx.setLineDash([]);
      ctx.lineDashOffset = 0;
      // A comet runs from the source toward the target. A live country is a stream of them, denser with volume.
      const comets = route.live ? Math.min(6, 2 + Math.floor(Math.log10(1 + route.events))) : 1;
      for (let n = 0; n < comets; n++)
        comet(points, route, dim, progress ?? ((phase * .36 + index * .21 + n / comets) % 1));
      ctx.globalCompositeOperation = "source-over";
      ctx.globalAlpha = 1;
    }
    function comet(points, route, dim, t) {
      const head = Math.min(64, Math.floor(t * 64));
      for (let k = Math.max(1, head - 9); k <= head; k++) {
        const a = points[k - 1], b = points[k];
        if (!a.visible || !b.visible) continue;
        ctx.globalAlpha = (dim ? .25 : .85) * (1 - (head - k) / 10);
        ctx.lineWidth = route.weight + 1.2;
        ctx.strokeStyle = "#ff8a90";
        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
      }
      const pulse = points[head];
      if (pulse.visible) {
        glow(pulse.x, pulse.y, 8, dim ? .2 : .75);
        ctx.globalAlpha = dim ? .35 : 1;
        dot(pulse.x, pulse.y, 1.7, "#ffe1e3");
      }
    }
    // Radial bloom around a point; the caller sets the composite mode.
    function glow(x, y, r, alpha) {
      const g = ctx.createRadialGradient(x, y, 0, x, y, r);
      g.addColorStop(0, "rgba(255,46,59,.85)");
      g.addColorStop(.45, "rgba(220,38,38,.32)");
      g.addColorStop(1, "rgba(220,38,38,0)");
      ctx.globalAlpha = alpha;
      dot(x, y, r, g);
    }

    function draw() {
      if (!width || !height) return;
      forward.copy(position({ lat, lon }));
      right.set(-Math.sin(lon*RAD), 0, -Math.cos(lon*RAD));
      up.crossVectors(forward, right);
      earth.draw(radius, width, height, right, up, forward);
      ctx.clearRect(0, 0, width, height);
      const longitude = ((lon % 360 + 540) % 360) - 180;
      const coords = `${Math.abs(lat).toFixed(1)}°${lat < 0 ? "S" : "N"}  ${Math.abs(longitude).toFixed(1)}°${longitude < 0 ? "W" : "E"}  ×${zoom.toFixed(1)}`;
      if (bearing.textContent !== coords) bearing.textContent = coords;
      drawStars();
      drawGrid();
      drawHud();
      routes.forEach((r, i) => beam(r, i));
      flashes = flashes.filter(f => phase - f.start < 1.4 / 1.5);
      flashes.forEach(f => beam(f, 0, (phase - f.start) / (1.4 / 1.5)));
      hits = [];
      // Camera controls overlaid on the stage count as occupied label space.
      const base = stage.getBoundingClientRect();
      const labels = [...stage.parentElement.querySelectorAll(".orbit-zoom")]
        .map(n => n.getBoundingClientRect()).filter(r => r.width && r.top < base.bottom && r.bottom > base.top)
        .map(r => ({ x: r.left - base.left - 4, y: r.top - base.top - 4, w: r.width + 8, h: r.height + 8 }));
      function label(p, name, city, count) {
        ctx.font = "500 11px ui-monospace, Menlo, monospace";
        const extra = count ? ctx.measureText(`  ${count}`).width : 0;
        const w = ctx.measureText(name).width + extra + 18;
        const x = p.x + w + 13 < width ? p.x + 10 : p.x - w - 10;
        const y = [p.y - 17, p.y + 5, p.y - 37].find(y =>
          y > 24 && y+18 < height-23 && !labels.some(b => x < b.x + b.w + 2 && x+w+2 > b.x && y < b.y + (b.h || 19) && y+19 > b.y));
        if (y === undefined || x < 2 || x + w > width - 2) return;
        const box = { x, y, w };
        labels.push(box);
        if (city) hits.push({ box, city });
        const strong = !selected || city === selected || !city;
        ctx.globalAlpha = strong ? 1 : .55;
        // Dark glass pill with a thin crimson border.
        ctx.beginPath(); ctx.roundRect(x, y, w, 18, 9);
        ctx.fillStyle = "rgba(13,14,18,.86)"; ctx.fill();
        ctx.lineWidth = 1;
        ctx.strokeStyle = !city || city === selected ? CRIMSON : "rgba(220,38,38,.6)"; ctx.stroke();
        ctx.fillStyle = "#f5f6f8"; ctx.fillText(name, x+9, y+12.5);
        if (count) { ctx.fillStyle = "#b6bdc8"; ctx.fillText(`  ${count}`, x + w - extra - 9, y + 12.5); }
        ctx.globalAlpha = 1;
      }
      if (target) {
        const p = project(target);
        if (p.visible) {
          const { x, y } = p;
          ctx.globalCompositeOperation = "lighter"; glow(x, y, 17, .7); ctx.globalCompositeOperation = "source-over";
          ctx.globalAlpha = 1;
          const beat = (phase * .55) % 1;
          ctx.strokeStyle = CRIMSON; ctx.lineWidth = 1.1; ctx.globalAlpha = (1 - beat) * .7;
          ctx.beginPath(); ctx.arc(x, y, 6 + beat * 18, 0, 2*Math.PI); ctx.stroke();
          ctx.globalAlpha = 1; ctx.strokeStyle = "#e5e7eb"; ctx.lineWidth = 1.2; ctx.beginPath();
          ctx.arc(x, y, 6.4, 0, 2*Math.PI); ctx.stroke();
          ctx.beginPath();
          for (const [dx,dy] of [[1,0],[-1,0],[0,1],[0,-1]]) {
            ctx.moveTo(x + dx*4, y + dy*4); ctx.lineTo(x + dx*10, y + dy*10);
          }
          ctx.stroke();
          // Slowly turning outer brackets mark the protected site.
          ctx.globalAlpha = .55; ctx.beginPath();
          for (let q = 0; q < 4; q++) {
            const a0 = phase * .5 + q * Math.PI / 2;
            ctx.moveTo(x + 15 * Math.cos(a0), y + 15 * Math.sin(a0));
            ctx.arc(x, y, 15, a0, a0 + .7);
          }
          ctx.stroke(); ctx.globalAlpha = 1;
          dot(x, y, 3, CRIMSON); dot(x, y, 1.1, "#fff"); label(p, "HQ");
        }
      }
      const sorted = selected ? [...routes].sort((a,b) => Number(b.city === selected) - Number(a.city === selected)) : routes;
      sorted.forEach((r, i) => {
        const p = project(r.source);
        if (!p.visible) return;
        const size = 1 + .25 * Math.log2(1 + r.events);
        const faint = selected && r.city !== selected;
        ctx.globalCompositeOperation = "lighter";
        glow(p.x, p.y, 8 + size * 2, faint ? .18 : .7);
        ctx.globalCompositeOperation = "source-over";
        // Two concentric ripples from each origin, staggered so sources do not beat together.
        for (let ring = 0; ring < 2; ring++) {
          const f = (phase * .55 + i * .37 + ring * .5) % 1;
          ctx.strokeStyle = CRIMSON; ctx.lineWidth = 1.1;
          ctx.globalAlpha = (1 - f) * (faint ? .2 : .65);
          ctx.beginPath(); ctx.arc(p.x, p.y, 3 + f * 13 * size, 0, 2*Math.PI); ctx.stroke();
        }
        ctx.globalAlpha = 1; dot(p.x, p.y, 3.2, CRIMSON);
        dot(p.x, p.y, 1.2, "#ffe1e3");
        if (r.city === selected) {
          ctx.strokeStyle = "#ffffff"; ctx.lineWidth = 1.2;
          ctx.beginPath(); ctx.arc(p.x, p.y, 9 + size * 2, 0, 2*Math.PI); ctx.stroke();
        }
        label(p, r.city, r.city, r.events);
        hits.push({ ...p, city: r.city });
      });
    }

    function invalidate() {
      if (active && !raf) raf = requestAnimationFrame(frame);
    }

    function frame(now) {
      raf = 0;
      if (!active) return;
      const elapsed = previous ? (now - previous)/1000 : 1/60;
      const dt = Math.min(.08, elapsed);
      previous = now;
      // A held globe freezes every motion (rotation, comets, ripples) so the loop can go idle.
      // Admin > UI sets the seconds per turn (WPSpin, 0 = still). An admin asked for that turn, so it
      // also runs under reduced motion; comets, ripples and camera flights do not.
      // The turn follows the clock, so a slow renderer does not slow it (a long stall counts as one second).
      const period = turning ? globalThis.WPSpin ?? SPIN_SECONDS : 0;
      if (running) phase += dt;
      if (period > 0) lon += Math.min(1, elapsed) * 360 / period;
      if (zoom !== targetZoom) {
        zoom = reduced || Math.abs(targetZoom - zoom) < .001 ? targetZoom :
          zoom + (targetZoom - zoom) * (1 - Math.exp(-dt * 18));
        projectCamera();
      }
      if (flight) {
        const progress = reduced ? 1 : Math.min(1, (now - flight.start) / 1100);
        const t = ease(progress);
        lon = flight.lon + flight.dx*t; lat = flight.lat + flight.dy*t;
        if (progress === 1) flight = null;
      }
      draw();
      if (!refining && atlasSize < wantedAtlas) refine();
      if (running || period > 0 || flight || zoom !== targetZoom) invalidate(); else previous = 0;
    }
    function setZoom(value) {
      targetZoom = Math.max(.65, Math.min(4.5, value));
      invalidate();
    }
    const zoomBy = factor => setZoom(targetZoom * factor);
    function setTactical(on) {
      if (tactical === on) return;
      tactical = on;
      stage.dataset.tactical = String(on);
      overheadChanged(on);
      invalidate();
    }
    function flyTo(loc, zoomTo) {
      flight = { lon, lat, dx: ((loc.lon - lon) % 360 + 540) % 360 - 180, dy: loc.lat - lat, start: performance.now() };
      if (zoomTo) setZoom(zoomTo);
      invalidate();
    }
    const fit = () => { setTactical(false); setZoom(1); };
    function engage(on) {
      if (engaged === on) return;
      engaged = on;
      stage.dataset.engaged = String(on);
    }
    function showWheelHint() {
      wheelHint.classList.add("is-shown");
      clearTimeout(hintTimer);
      hintTimer = setTimeout(() => wheelHint.classList.remove("is-shown"), 1600);
    }
    const stopSizing = observeCanvasSize(stage, resize);
    on(surface, "webglcontextlost", lost);
    on(overlay, "wheel", e => {
      // Plain wheel scrolls the page. Trackpad pinch arrives as a ctrl+wheel.
      if (!engaged && !e.ctrlKey && !e.metaKey) { showWheelHint(); return; }
      e.preventDefault();
      const pixels = e.deltaY * (e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? height : 1);
      zoomBy(Math.exp(-Math.max(-240, Math.min(240, pixels)) * .0025));
    }, { passive: false });
    on(overlay, "dblclick", fit);
    const pointers = new Map();
    const distance = (a, b) => Math.hypot(a.x - b.x, a.y - b.y);
    function beginGesture(moved) {
      const [a, b] = pointers.values();
      gesture = a ? { ...a, lon, lat, moved, zoom: targetZoom, span: b ? Math.max(1, distance(a, b)) : 0 } : null;
    }
    // The camera buttons sit beside the stage; using them keeps the globe engaged.
    const region = stage.parentElement || stage;
    on(region, "pointerleave", e => { if (e.pointerType === "mouse" && !pointers.size) engage(false); });
    on(document, "pointerdown", e => { if (!region.contains(e.target)) engage(false); });
    on(window, "scroll", () => { if (!pointers.size) engage(false); }, { passive: true });
    on(overlay, "pointerdown", e => {
      if (e.button !== 0 || pointers.size === 2) return;
      engage(true);
      wheelHint.classList.remove("is-shown");
      pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
      overlay.setPointerCapture(e.pointerId);
      beginGesture(pointers.size === 2);
      if (pointers.size === 2) { flight = null; drag(); }
    });
    on(overlay, "pointermove", e => {
      if (!pointers.has(e.pointerId)) return;
      pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
      if (gesture.span) {
        const [a, b] = pointers.values();
        setZoom(gesture.zoom * distance(a, b) / gesture.span);
        return;
      }
      const dx = e.clientX - gesture.x, dy = e.clientY - gesture.y;
      if (!gesture.moved && Math.hypot(dx,dy) < 4) return;
      if (!gesture.moved) { gesture.moved = true; flight = null; setTactical(false); drag(); }
      lon = gesture.lon - dx * 65/radius;
      lat = Math.max(-85, Math.min(85, gesture.lat + dy * 65/radius));
      invalidate();
    });
    function endGesture(e) {
      if (!pointers.delete(e.pointerId)) return;
      if (e.type === "pointerup" && gesture && !gesture.moved) {
        const hit = hits.find(p => p.box
          ? e.offsetX >= p.box.x && e.offsetX <= p.box.x+p.box.w && e.offsetY >= p.box.y && e.offsetY <= p.box.y+18
          : Math.hypot(p.x - e.offsetX, p.y - e.offsetY) < 13);
        if (hit) select(hit.city);
      }
      beginGesture(true);
    }
    for (const event of ["pointerup", "pointercancel", "lostpointercapture"]) on(overlay, event, endGesture);
    return {
      zoomBy, fit,
      overhead(on) {
        if (on && !hq) return;
        setTactical(on);
        if (on) { running = turning = false; flyTo(hq, 2.6); } else setZoom(1);
      },
      data(rows, site) {
        hq = site || null;
        target = hq && position(hq);
        rings = hq ? RINGS_KM.map(km => ({ km, label: position(destination(hq, 0, km / 6371)),
          line: Array.from({ length: 91 }, (_, i) => position(destination(hq, i * 4, km / 6371))) })) : [];
        routes = hq ? rows.map(r => ({ ...r, source: position(r), path: r.outbound ? track(hq, r) : track(r, hq), weight: .65 + .19*Math.log2(1+r.events) })) : [];
        invalidate();
      },
      state(visible, rotate, reducedMotion) {
        reduced = reducedMotion;
        running = rotate && !reduced;
        turning = rotate;
        active = visible;
        if (active) invalidate();
        else { cancelAnimationFrame(raf); raf = 0; previous = 0; pointers.clear(); gesture = null; }
      },
      fly(r) { setTactical(false); flyTo(r, Math.max(Math.min(targetZoom, 2), 1.6)); },
      highlight(city) { selected = city; invalidate(); },
      pulse(loc, dest, sev) {
        if (active && running && flashes.length < 16) flashes.push({ path: track(loc,dest), sev, weight: 1.6, start: phase });
      },
      dispose() {
        active = false;
        cancelAnimationFrame(raf); clearTimeout(hintTimer); stopSizing(); listeners.abort();
        gl.getExtension("WEBGL_lose_context")?.loseContext();
        surface.remove(); overlay.remove(); wheelHint.remove();
      },
    };
  }
}
