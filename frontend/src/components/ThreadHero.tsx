"use client";
/** The signature: a dependency constellation in 3D. A CVE ignites at a buried node, and three
 *  crimson threads draw themselves outward along the graph to the applications that carry it.
 *  The product thesis — follow the thread — as the first thing a judge sees. */
import { useEffect, useRef } from "react";
import * as THREE from "three";
import { gsap, reduced } from "@/lib/motion";

const GREY = new THREE.Color("#8593a8");
const DIM = new THREE.Color("#4a566b");
const CRIMSON = new THREE.Color("#ff3b57");
const NODE_COUNT = 130;

function glowTexture(): THREE.CanvasTexture {
  const c = document.createElement("canvas");
  c.width = c.height = 64;
  const g = c.getContext("2d")!;
  const grad = g.createRadialGradient(32, 32, 0, 32, 32, 32);
  grad.addColorStop(0, "rgba(255,255,255,1)");
  grad.addColorStop(0.4, "rgba(255,255,255,0.45)");
  grad.addColorStop(1, "rgba(255,255,255,0)");
  g.fillStyle = grad;
  g.fillRect(0, 0, 64, 64);
  return new THREE.CanvasTexture(c);
}

export function ThreadHero() {
  const host = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = host.current;
    if (!el) return;

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(50, el.clientWidth / el.clientHeight, 1, 300);
    camera.position.set(0, 0, 72);
    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    renderer.setSize(el.clientWidth, el.clientHeight);
    el.appendChild(renderer.domElement);

    const group = new THREE.Group();
    group.rotation.x = 0.1;
    scene.add(group);
    const sprite = glowTexture();

    // --- the constellation ---------------------------------------------------------------
    const rng = (() => {
      let s = 42;
      return () => ((s = (s * 16807) % 2147483647) - 1) / 2147483646;
    })();
    const nodes: THREE.Vector3[] = [];
    while (nodes.length < NODE_COUNT) {
      const v = new THREE.Vector3((rng() * 2 - 1) * 58, (rng() * 2 - 1) * 30, (rng() * 2 - 1) * 22);
      if ((v.x / 58) ** 2 + (v.y / 30) ** 2 + (v.z / 22) ** 2 <= 1) nodes.push(v);
    }

    const positions = new Float32Array(nodes.length * 3);
    const colors = new Float32Array(nodes.length * 3);
    nodes.forEach((v, i) => {
      positions.set([v.x, v.y, v.z], i * 3);
      const c = rng() > 0.5 ? GREY : DIM;
      colors.set([c.r, c.g, c.b], i * 3);
    });
    const pointsGeo = new THREE.BufferGeometry();
    pointsGeo.setAttribute("position", new THREE.BufferAttribute(positions, 3));
    pointsGeo.setAttribute("color", new THREE.BufferAttribute(colors, 3));
    const pointsMat = new THREE.PointsMaterial({
      size: 1.7,
      map: sprite,
      vertexColors: true,
      transparent: true,
      opacity: 0.85,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });
    group.add(new THREE.Points(pointsGeo, pointsMat));

    // edges: each node to its two nearest neighbours
    const edgeVerts: number[] = [];
    const seen = new Set<string>();
    nodes.forEach((a, i) => {
      const near = nodes
        .map((b, j) => ({ j, d: a.distanceToSquared(b) }))
        .filter((x) => x.j !== i)
        .sort((x, y) => x.d - y.d)
        .slice(0, 2);
      for (const { j } of near) {
        const key = i < j ? `${i}-${j}` : `${j}-${i}`;
        if (seen.has(key)) continue;
        seen.add(key);
        edgeVerts.push(a.x, a.y, a.z, nodes[j].x, nodes[j].y, nodes[j].z);
      }
    });
    const edgeGeo = new THREE.BufferGeometry();
    edgeGeo.setAttribute("position", new THREE.BufferAttribute(new Float32Array(edgeVerts), 3));
    group.add(
      new THREE.LineSegments(
        edgeGeo,
        new THREE.LineBasicMaterial({ color: "#232f40", transparent: true, opacity: 0.55 })
      )
    );

    // --- the story: one buried node, three exposed applications ---------------------------
    const byX = [...nodes].sort((a, b) => a.x - b.x);
    const buried = byX.slice(0, 10).sort((a, b) => Math.abs(a.y) + Math.abs(a.z) - (Math.abs(b.y) + Math.abs(b.z)))[0];
    const right = byX.slice(-14);
    const apps = [right[1], right[6], right[12]].filter(Boolean) as THREE.Vector3[];

    const appGeo = new THREE.BufferGeometry();
    const appPos = new Float32Array(apps.length * 3);
    const appCol = new Float32Array(apps.length * 3);
    apps.forEach((v, i) => {
      appPos.set([v.x, v.y, v.z], i * 3);
      appCol.set([GREY.r, GREY.g, GREY.b], i * 3);
    });
    appGeo.setAttribute("position", new THREE.BufferAttribute(appPos, 3));
    appGeo.setAttribute("color", new THREE.BufferAttribute(appCol, 3));
    const appMat = new THREE.PointsMaterial({
      size: 5,
      map: sprite,
      vertexColors: true,
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });
    group.add(new THREE.Points(appGeo, appMat));

    const tintApp = (i: number, color: THREE.Color) => {
      appCol.set([color.r, color.g, color.b], i * 3);
      appGeo.getAttribute("color").needsUpdate = true;
    };

    // the flare at the epicentre
    const flareGeo = new THREE.BufferGeometry();
    flareGeo.setAttribute("position", new THREE.BufferAttribute(new Float32Array([buried.x, buried.y, buried.z]), 3));
    const flareMat = new THREE.PointsMaterial({
      size: 2.5,
      map: sprite,
      color: CRIMSON,
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });
    group.add(new THREE.Points(flareGeo, flareMat));

    // three threads: buried -> app, routed through two nearby waypoints so they read as hops
    const SEGMENTS = 160;
    const threads = apps.map((app) => {
      const mids = nodes
        .filter((n) => n !== buried && n !== app)
        .map((n) => {
          const t =
            n.clone().sub(buried).dot(app.clone().sub(buried)) / app.clone().sub(buried).lengthSq();
          const onSeg = buried.clone().lerp(app, THREE.MathUtils.clamp(t, 0, 1));
          return { n, t, off: n.distanceTo(onSeg) };
        })
        .filter((x) => x.t > 0.2 && x.t < 0.8 && x.off < 16)
        .sort((a, b) => a.t - b.t);
      const way = mids.length >= 2 ? [mids[0].n, mids[mids.length - 1].n] : [buried.clone().lerp(app, 0.5).add(new THREE.Vector3(0, 6, 4))];
      const curve = new THREE.CatmullRomCurve3([buried, ...way, app]);
      const pts = curve.getPoints(SEGMENTS);
      const geo = new THREE.BufferGeometry().setFromPoints(pts);
      geo.setDrawRange(0, 0);
      const mat = new THREE.LineBasicMaterial({ color: CRIMSON, transparent: true, opacity: 0.9 });
      const line = new THREE.Line(geo, mat);
      group.add(line);
      return { geo, mat };
    });

    // --- motion ---------------------------------------------------------------------------
    const still = reduced();
    let tl: gsap.core.Timeline | null = null;
    if (still) {
      threads.forEach((t) => t.geo.setDrawRange(0, SEGMENTS + 1));
      apps.forEach((_, i) => tintApp(i, CRIMSON));
      flareMat.size = 7;
    } else {
      const draw = threads.map(() => ({ count: 0 }));
      tl = gsap.timeline({ repeat: -1, repeatDelay: 1.6 });
      tl.set(
        threads.map((t) => t.mat),
        { opacity: 0.9 }
      )
        .add(() => apps.forEach((_, i) => tintApp(i, GREY)))
        .to(flareMat, { size: 11, duration: 0.5, ease: "power2.out" }, 0.4)
        .to(flareMat, { size: 6.5, duration: 0.5, ease: "power2.inOut" }, ">");
      draw.forEach((d, i) => {
        tl!.to(
          d,
          {
            count: SEGMENTS + 1,
            duration: 1.15,
            ease: "power2.inOut",
            onUpdate: () => threads[i].geo.setDrawRange(0, Math.round(d.count)),
            onComplete: () => tintApp(i, CRIMSON),
          },
          0.8 + i * 0.4
        );
      });
      tl.to({}, { duration: 2.4 }) // hold — let it be read
        .to(
          threads.map((t) => t.mat),
          { opacity: 0, duration: 0.9, ease: "power1.in" }
        )
        .to(flareMat, { size: 2.5, duration: 0.7 }, "<")
        .add(() => {
          draw.forEach((d, i) => {
            d.count = 0;
            threads[i].geo.setDrawRange(0, 0);
          });
        });
    }

    // render loop + parallax
    const mouse = { x: 0, y: 0 };
    const onMouse = (e: MouseEvent) => {
      mouse.x = (e.clientX / window.innerWidth) * 2 - 1;
      mouse.y = (e.clientY / window.innerHeight) * 2 - 1;
    };
    window.addEventListener("mousemove", onMouse);

    let raf = 0;
    const render = () => {
      group.rotation.y += 0.00055;
      camera.position.x += (mouse.x * 4 - camera.position.x) * 0.03;
      camera.position.y += (-mouse.y * 2.5 - camera.position.y) * 0.03;
      camera.lookAt(0, 0, 0);
      renderer.render(scene, camera);
      if (!still) raf = requestAnimationFrame(render);
    };
    render();

    const onResize = () => {
      camera.aspect = el.clientWidth / el.clientHeight;
      camera.updateProjectionMatrix();
      renderer.setSize(el.clientWidth, el.clientHeight);
      if (still) renderer.render(scene, camera);
    };
    const ro = new ResizeObserver(onResize);
    ro.observe(el);

    return () => {
      cancelAnimationFrame(raf);
      tl?.kill();
      ro.disconnect();
      window.removeEventListener("mousemove", onMouse);
      [pointsGeo, edgeGeo, appGeo, flareGeo].forEach((g) => g.dispose());
      threads.forEach((t) => {
        t.geo.dispose();
        t.mat.dispose();
      });
      [pointsMat, appMat, flareMat].forEach((m) => m.dispose());
      sprite.dispose();
      renderer.dispose();
      el.removeChild(renderer.domElement);
    };
  }, []);

  return <div ref={host} className="absolute inset-0" aria-hidden />;
}
