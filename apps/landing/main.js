/* GuardPilot landing page: 3D hero, tilt, toast */
(function () {
  'use strict';

  var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ---------------- WebGL hero ---------------- */
  var canvas = document.getElementById('core');
  var hero = canvas && canvas.closest('.hero');

  function fallback() {
    if (hero) hero.classList.add('hero--static');
    if (canvas) canvas.style.display = 'none';
  }

  if (canvas && hero && window.WebGLRenderingContext) {
    var gl = canvas.getContext('webgl', { antialias: false, alpha: false, powerPreference: 'high-performance' }) || canvas.getContext('experimental-webgl');
    if (!gl) {
      fallback();
    } else {
      var vertSrc = 'attribute vec2 a;void main(){gl_Position=vec4(a,0.0,1.0);}';
      var fragSrc = [
        'precision highp float;',
        'uniform vec2 uRes; uniform float uTime; uniform vec2 uPtr; uniform float uActive; uniform vec3 uCamPos;',
        'float hash21(vec2 p){ return fract(sin(dot(p, vec2(127.1, 311.7))) * 43758.5453); }',
        'mat3 rotX(float a){ float c=cos(a), s=sin(a); return mat3(1.,0.,0., 0.,c,-s, 0.,s,c); }',
        'mat3 rotY(float a){ float c=cos(a), s=sin(a); return mat3(c,0.,-s, 0.,1.,0., s,0.,c); }',
        'mat3 rotZ(float a){ float c=cos(a), s=sin(a); return mat3(c,-s,0., s,c,0., 0.,0.,1.); }',
        'float sdTorus(vec3 p, vec2 t){ vec2 q = vec2(length(p.xz) - t.x, p.y); return length(q) - t.y; }',
        'float map(vec3 p, out float m){',
        '  float d = length(p) - 0.36; m = 0.0;',
        '  float t; vec3 q;',
        '  q = rotX(0.95) * rotZ(0.52) * rotY(uTime * 0.33) * p;',
        '  t = sdTorus(q, vec2(1.02, 0.055)); if (t < d) { d = t; m = 1.0; }',
        '  q = rotX(-0.68) * rotZ(1.12) * rotY(uTime * -0.26) * p;',
        '  t = sdTorus(q, vec2(1.30, 0.048)); if (t < d) { d = t; m = 2.0; }',
        '  q = rotX(0.42) * rotZ(-1.06) * rotY(uTime * 0.20) * p;',
        '  t = sdTorus(q, vec2(1.58, 0.042)); if (t < d) { d = t; m = 3.0; }',
        '  return d;',
        '}',
        'vec3 calcNormal(vec3 p){',
        '  float m; vec2 e = vec2(1.0, -1.0) * 0.0016;',
        '  return normalize(e.xyy * map(p + e.xyy, m) + e.yyx * map(p + e.yyx, m) + e.yxy * map(p + e.yxy, m) + e.xxx * map(p + e.xxx, m));',
        '}',
        'vec3 ringColor(float m){',
        '  if (m < 1.5) return vec3(1.0, 0.70, 0.32);',
        '  if (m < 2.5) return vec3(0.35, 0.91, 0.71);',
        '  return vec3(0.46, 0.70, 1.0);',
        '}',
        'void main(){',
        '  vec2 uv = (2.0 * gl_FragCoord.xy - uRes) / uRes.y;',
        '  vec3 ro = uCamPos + vec3(uPtr.x * 0.42, -uPtr.y * 0.28, 0.0);',
        '  float zoom = 1.55;',
        '  vec3 rd = normalize(vec3(uv, -zoom));',
        '  vec3 col = mix(vec3(0.010, 0.018, 0.022), vec3(0.016, 0.032, 0.036), clamp(uv.y * 0.6 + 0.5, 0.0, 1.0));',
        '  vec2 c0 = -zoom * ro.xy / ro.z;',
        '  vec2 dl = uv - c0;',
        '  col += vec3(0.035, 0.13, 0.12) * exp(-dot(dl, dl) * 0.5) * 0.85;',
        '  col += vec3(0.13, 0.075, 0.025) * exp(-dot(dl, dl) * 1.4) * 0.9;',
        '  float t = 0.0; float m = 0.0; float halo = 0.0; bool hit = false;',
        '  for (int i = 0; i < 96; i++){',
        '    vec3 p = ro + rd * t;',
        '    float dm = map(p, m);',
        '    halo += exp(-dm * 10.0) * 0.012;',
        '    if (dm < 0.0014){ hit = true; break; }',
        '    t += dm * 0.8;',
        '    if (t > 14.0) break;',
        '  }',
        '  col += vec3(0.45, 0.78, 0.72) * halo;',
        '  if (hit){',
        '    vec3 p = ro + rd * t;',
        '    vec3 n = calcNormal(p);',
        '    vec3 v = -rd;',
        '    float fres = pow(1.0 - clamp(dot(n, v), 0.0, 1.0), 3.0);',
        '    vec3 L1 = normalize(vec3(-0.55, 0.75, 0.55));',
        '    vec3 L2 = normalize(vec3(0.75, -0.35, 0.35));',
        '    vec3 L3 = normalize(vec3(0.1, 0.35, -0.9));',
        '    float diff = max(dot(n, L1), 0.0);',
        '    float fill = max(dot(n, L2), 0.0);',
        '    float back = max(dot(n, L3), 0.0);',
        '    float spec = pow(max(dot(n, normalize(L1 + v)), 0.0), 64.0);',
        '    float spec2 = pow(max(dot(n, normalize(L2 + v)), 0.0), 32.0);',
        '    vec3 c;',
        '    if (m < 0.5){',
        '      c = vec3(0.018, 0.03, 0.035) * (0.4 + 0.9 * diff);',
        '      c += vec3(1.0, 0.78, 0.5) * spec * 1.4;',
        '      c += vec3(0.45, 0.9, 0.8) * spec2 * 0.55;',
        '      c += vec3(0.2, 0.52, 0.52) * fres * 0.5;',
        '      c += vec3(1.0, 0.72, 0.4) * pow(fres, 2.0) * 0.22;',
        '    } else {',
        '      vec3 mc = ringColor(m);',
        '      float focused = step(0.0, uActive);',
        '      float isAct = abs(uActive - (m - 1.0)) < 0.5 ? 1.0 : 0.0;',
        '      float k = mix(1.0, mix(0.28, 1.0, isAct), focused);',
        '      c = mc * (0.12 + 0.5 * diff + 0.16 * fill) * k;',
        '      c += mc * (0.28 + 0.55 * isAct * focused) * (0.35 + 0.65 * fres) * k;',
        '      c += vec3(1.0, 0.92, 0.82) * spec * 1.5 * k;',
        '      c += vec3(0.5, 0.85, 0.9) * spec2 * 0.5 * k;',
        '      c += mc * back * 0.22 * k;',
        '    }',
        '    col = mix(col, c, clamp(exp(-0.02 * t * t) + 0.35, 0.0, 1.0));',
        '  }',
        '  col = 1.0 - exp(-col * 1.35);',
        '  float vig = 1.0 - 0.3 * smoothstep(0.45, 1.4, length(uv * vec2(0.6, 0.9)));',
        '  col *= vig;',
        '  col += (hash21(gl_FragCoord.xy + 7.0) - 0.5) * 0.02;',
        '  gl_FragColor = vec4(max(col, 0.0), 1.0);',
        '}'
      ].join('\n');

      function compile(type, src) {
        var sh = gl.createShader(type);
        gl.shaderSource(sh, src);
        gl.compileShader(sh);
        if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) {
          console.warn('GuardPilot hero shader:', gl.getShaderInfoLog(sh));
          gl.deleteShader(sh);
          return null;
        }
        return sh;
      }

      var vs = compile(gl.VERTEX_SHADER, vertSrc);
      var fs = compile(gl.FRAGMENT_SHADER, fragSrc);
      var prog = vs && fs ? gl.createProgram() : null;
      if (prog) {
        gl.attachShader(prog, vs);
        gl.attachShader(prog, fs);
        gl.linkProgram(prog);
        if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
          console.warn('GuardPilot hero program:', gl.getProgramInfoLog(prog));
          prog = null;
        }
      }

      if (!prog) {
        fallback();
      } else {
        gl.useProgram(prog);
        var buf = gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER, buf);
        gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
        var loc = gl.getAttribLocation(prog, 'a');
        gl.enableVertexAttribArray(loc);
        gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);

        var U = {
          res: gl.getUniformLocation(prog, 'uRes'),
          time: gl.getUniformLocation(prog, 'uTime'),
          ptr: gl.getUniformLocation(prog, 'uPtr'),
          active: gl.getUniformLocation(prog, 'uActive'),
          cam: gl.getUniformLocation(prog, 'uCamPos')
        };

        var cam = [0, 0, 5];
        var ptr = { x: 0, y: 0, tx: 0, ty: 0 };
        var active = -1;

        function layout() {
          var w = hero.clientWidth;
          var h = hero.clientHeight;
          var dpr = Math.min(window.devicePixelRatio || 1, 1.5);
          var cw = Math.max(1, Math.round(w * dpr));
          var ch = Math.max(1, Math.round(h * dpr));
          if (canvas.width !== cw || canvas.height !== ch) {
            canvas.width = cw;
            canvas.height = ch;
          }
          gl.viewport(0, 0, cw, ch);
          var aspect = w / Math.max(h, 1);
          if (aspect >= 1.15) {
            cam = [-1.46, 0.04, 4.9];
          } else if (aspect >= 0.8) {
            cam = [0.0, 0.62, 6.1];
          } else {
            cam = [0.0, 0.7, 6.9];
          }
        }

        function draw(time) {
          gl.uniform2f(U.res, canvas.width, canvas.height);
          gl.uniform1f(U.time, time);
          gl.uniform2f(U.ptr, ptr.x, ptr.y);
          gl.uniform1f(U.active, active);
          gl.uniform3f(U.cam, cam[0], cam[1], cam[2]);
          gl.drawArrays(gl.TRIANGLES, 0, 3);
        }

        layout();
        window.addEventListener('resize', function () {
          layout();
          if (reduceMotion) draw(0);
        });

        if (reduceMotion) {
          draw(0);
        } else {
          var start = performance.now();
          var loop = function (now) {
            ptr.x += (ptr.tx - ptr.x) * 0.06;
            ptr.y += (ptr.ty - ptr.y) * 0.06;
            draw((now - start) / 1000);
            requestAnimationFrame(loop);
          };
          requestAnimationFrame(loop);
          hero.addEventListener('pointermove', function (e) {
            var r = hero.getBoundingClientRect();
            ptr.tx = ((e.clientX - r.left) / r.width - 0.5) * 2;
            ptr.ty = ((e.clientY - r.top) / r.height - 0.5) * 2;
          });
          hero.addEventListener('pointerleave', function () { ptr.tx = 0; ptr.ty = 0; });
        }

        Array.prototype.forEach.call(document.querySelectorAll('.legend[data-ring]'), function (el) {
          var ring = Number(el.getAttribute('data-ring'));
          function on() { active = ring; if (reduceMotion) draw(0); }
          function off() { active = -1; if (reduceMotion) draw(0); }
          el.addEventListener('mouseenter', on);
          el.addEventListener('mouseleave', off);
          el.addEventListener('focus', on);
          el.addEventListener('blur', off);
        });
      }
    }
  }

  /* ---------------- 3D tilt on product mockups ---------------- */
  if (!reduceMotion) {
    Array.prototype.forEach.call(document.querySelectorAll('[data-tilt]'), function (stage) {
      var win = stage.querySelector('.window');
      if (!win) return;
      stage.addEventListener('pointermove', function (e) {
        var r = stage.getBoundingClientRect();
        var x = (e.clientX - r.left) / r.width - 0.5;
        var y = (e.clientY - r.top) / r.height - 0.5;
        win.style.setProperty('--ry', (-9 + x * 16).toFixed(2));
        win.style.setProperty('--rx', (5 - y * 12).toFixed(2));
      });
      stage.addEventListener('pointerleave', function () {
        win.style.setProperty('--ry', '-9');
        win.style.setProperty('--rx', '5');
      });
    });
  }

  /* ---------------- Pricing buttons: honest placeholder notice ---------------- */
  var toast = document.getElementById('toast');
  var toastTimer = null;
  var messages = {
    Home: 'The Home download link is not live yet. This page is a preview.',
    Advanced: 'The Advanced checkout link is not live yet. This page is a preview.',
    Fleet: 'The Fleet checkout link is not live yet. This page is a preview.'
  };
  Array.prototype.forEach.call(document.querySelectorAll('[data-buy]'), function (btn) {
    btn.addEventListener('click', function () {
      if (!toast) return;
      toast.textContent = messages[btn.getAttribute('data-buy')] || messages.Advanced;
      toast.classList.add('show');
      clearTimeout(toastTimer);
      toastTimer = setTimeout(function () { toast.classList.remove('show'); }, 3600);
    });
  });
})();
