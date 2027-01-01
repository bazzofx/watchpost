// The mechanical spider sprite. The picture is cut once into a body and eight legs,
// and each leg swings a little around its hip. Without Image (tests) nothing is drawn.
const SOURCE = 1254; // outline coordinates below are in the original artwork's pixels
const CENTRE = [622, 530];
const LEFT = [
  { hip: [515, 388], mirror: 1245, outline: [476,404,450,378,426,312,402,268,382,200,352,132,338,95,348,68,385,38,418,0,448,0,468,38,510,92,498,102,468,70,442,45,428,75,410,105,428,160,468,222,492,266,522,332,536,356,544,380] },
  { hip: [525, 445], mirror: 1261, outline: [528,422,490,402,444,370,400,300,355,258,330,238,310,232,218,243,140,278,128,290,80,370,50,430,24,492,44,492,76,432,98,398,132,358,162,324,222,298,296,304,372,382,422,434,458,458,510,470,538,445] },
  { hip: [532, 482], mirror: 1236, outline: [528,461,500,467,450,468,400,457,345,443,298,443,280,453,238,478,188,522,128,598,82,652,64,690,42,800,32,870,20,980,44,980,60,884,84,792,115,730,145,685,222,592,272,542,322,518,400,530,470,532,505,516,543,498] },
  { hip: [538, 527], mirror: 1245, outline: [522,508,486,518,440,548,408,575,382,594,364,612,345,650,330,705,305,780,276,850,256,890,246,930,236,1000,224,1100,218,1180,222,1250,244,1250,254,1180,268,1110,286,1050,306,965,326,932,338,890,380,822,400,752,425,692,445,658,468,614,493,580,528,550,558,538] },
];
const pairs = outline => Array.from({ length: outline.length / 2 }, (_, i) => [outline[i * 2], outline[i * 2 + 1]]);
// Neighbouring legs, and the two legs of a pair, step in opposite halves of the stride.
const LEGS = LEFT.flatMap((leg, i) => [
  { hip: leg.hip, points: pairs(leg.outline), side: 1, beat: i % 2 },
  { hip: [leg.mirror - leg.hip[0], leg.hip[1]], points: pairs(leg.outline).map(([x, y]) => [leg.mirror - x, y]), side: -1, beat: (i + 1) % 2 },
]);

const STEPS = 16;                  // poses in one stride; each is rendered once, then copied
const frames = new Map();
let image = null, parts = null;

function load() {
  if (image || typeof Image === "undefined") return;
  image = new Image();
  image.src = new URL("./images/graph/spider.png", import.meta.url).href;
}

function slice() {
  const side = image.naturalWidth, k = side / SOURCE;
  const layer = paint => {
    const canvas = document.createElement("canvas");
    canvas.width = canvas.height = side;
    const g = canvas.getContext("2d");
    paint(g);
    return canvas;
  };
  const trace = (g, points) => {
    points.forEach(([x, y], i) => i ? g.lineTo(x * k, y * k) : g.moveTo(x * k, y * k));
    g.closePath();
  };
  const legs = LEGS.map(leg => layer(g => {
    g.beginPath(); trace(g, leg.points); g.clip(); g.drawImage(image, 0, 0);
  }));
  const body = layer(g => {
    g.drawImage(image, 0, 0);
    g.globalCompositeOperation = "destination-out";
    for (const leg of LEGS) { g.beginPath(); trace(g, leg.points); g.fill(); }
  });
  // The joints stay put beneath the swinging legs, so a cut never opens into a gap.
  const joints = layer(g => {
    g.beginPath();
    for (const { hip: [x, y] } of LEGS) { g.moveTo(x * k + 17 * k, y * k); g.arc(x * k, y * k, 17 * k, 0, Math.PI * 2); }
    g.clip(); g.drawImage(image, 0, 0);
  });
  return { legs, body, joints };
}

// One pose, centred on the body, with the whole artwork `pixels` wide.
function frame(step, pixels) {
  const key = step + "/" + pixels;
  let canvas = frames.get(key);
  if (canvas) return canvas;
  if (frames.size >= 4 * STEPS) frames.delete(frames.keys().next().value);
  canvas = document.createElement("canvas");
  canvas.width = canvas.height = Math.ceil(pixels * 1.2);
  const ctx = canvas.getContext("2d"), side = image.naturalWidth, k = side / SOURCE;
  ctx.imageSmoothingQuality = "high";
  ctx.translate(canvas.width / 2, canvas.height / 2);
  const shade = ctx.createRadialGradient(pixels * .02, pixels * .06, 0, pixels * .02, pixels * .06, pixels * .3);
  shade.addColorStop(0, "#000b"); shade.addColorStop(1, "#0000");
  ctx.fillStyle = shade;
  ctx.beginPath(); ctx.arc(pixels * .02, pixels * .06, pixels * .3, 0, Math.PI * 2); ctx.fill();
  ctx.scale(pixels / side, pixels / side);
  ctx.translate(-CENTRE[0] * k, -CENTRE[1] * k);
  if (step < 0) ctx.drawImage(image, 0, 0);
  else {
    parts ||= slice();
    ctx.drawImage(parts.joints, 0, 0);
    LEGS.forEach((leg, i) => {
      const stride = Math.sin(step / STEPS * Math.PI * 2 + leg.beat * Math.PI);
      ctx.save();
      ctx.translate(leg.hip[0] * k, leg.hip[1] * k);
      ctx.rotate(stride * leg.side * .07);
      ctx.translate(-leg.hip[0] * k, -leg.hip[1] * k);
      ctx.drawImage(parts.legs[i], 0, 0);
      ctx.restore();
    });
    ctx.drawImage(parts.body, 0, 0);
  }
  frames.set(key, canvas);
  return canvas;
}

// size is the width of the whole artwork on screen; phase null holds the spider still.
export function drawSpider(ctx, x, y, angle, phase, size) {
  load();
  if (!image?.complete || !image.naturalWidth) return;
  const dpr = ctx.getTransform?.().a || 1;
  const pixels = Math.min(image.naturalWidth, Math.ceil(size * dpr / 48) * 48);
  const turns = phase == null ? 0 : phase / (Math.PI * 2);
  const step = phase == null ? -1 : Math.floor((turns - Math.floor(turns)) * STEPS);
  const pose = frame(step, pixels), drawn = pose.width * size / pixels;
  ctx.save();
  ctx.translate(x, y); ctx.rotate(angle);
  ctx.drawImage(pose, -drawn / 2, -drawn / 2, drawn, drawn);
  ctx.restore();
}
