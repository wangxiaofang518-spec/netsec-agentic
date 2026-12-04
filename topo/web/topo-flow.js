/* ============================================================
   topo-flow.js — 链路流量动画层（2026-11-28）
   在 SASE ⇄ 防火墙的 IPsec 链路（SC ×2 + RN ×2）上绘制双向流动的“数据包”光点：
     • 仅当 status.json 中该链路 tunnel=up 时显示；down / warn 时不显示（保留原有红色虚线告警）
     • 光点颜色沿用链路原色（SC 蓝 / RN 绿），不改动原线条
     • 密度与速度按该隧道所属防火墙的实时吞吐（traffic_bps）分档；无吞吐数据时为低速“心跳”
     • BGP 已建立的链路双向流动；静态路由链路同样双向，但无吞吐数据时仅显示心跳
     • 支持顶栏 “Traffic Flow” 开关（记忆在 localStorage），并尊重系统 prefers-reduced-motion
   纯增量：只监听 topo-live.js 派发的 'topo:snapshot' 事件，不修改其它脚本逻辑。
   回滚：删除 index.html 中 topo-flow.js 的 <script> 与 data-flow-toggle 开关即可。
   ============================================================ */
(function () {
  'use strict';

  var SVGNS = 'http://www.w3.org/2000/svg';
  // 链路 id → 该隧道所属防火墙节点（用于读取 traffic_bps）
  var FLOW_LINKS = {
    'sc-aws-hk': 'scvm',
    'sc-aws-sg': 'aws-sg',
    'pq-hk-sg': 'scvm',      // 2026-12-04 post-quantum IPsec DC-to-DC
    'rn-azure-cn': 'gpgw',
    'rn-alibaba': 'aivm',
    // 2026-12-01 AI agent workflow (Azure HK) — packets show the agent's request path
    'rn-azure-hk': 'pavm-hk',
    'ai-access': 'aiagent',
    'ai-login': 'entra',
    'ai-lan': 'pavm-hk',
    'ai-egress': 'pavm-hk',
    'pb-ep': 'byod',
    'ai-airs': 'aigw',
    'ai-bedrock': 'pavm-hk',
    'wb-lan': 'workbuddy',
    // 2026-12-01 syslog feeds → ELK: one-way packets toward ELK in the log colour
    'syslog-gpgw': 'gpgw',
    'syslog-scvm': 'scvm',
    'syslog-sg': 'aws-sg',
    'syslog-prisma': 'prisma'
  };
  // one-way links (logs only flow to ELK): fixed gentle tier, no return packets
  var ONE_WAY = { 'syslog-gpgw': 1, 'syslog-scvm': 1, 'syslog-sg': 1, 'syslog-prisma': 1 };
  var LOG_TIER = { name: 'log', fwd: 3, rev: 0, dur: 3.2, op: 0.95 };
  var STORE_KEY = 'topoFlowEnabled';
  var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var enabled = (function () {
    try { var v = localStorage.getItem(STORE_KEY); return v === null ? true : v === '1'; } catch (e) { return true; }
  })();
  var LAST = null;

  // 吞吐分档：fwd/rev 光点数量、单程时长（秒）、透明度
  function tierFor(bps) {
    if (bps == null || isNaN(bps)) return { name: 'idle', fwd: 1, rev: 1, dur: 4.6, op: 0.55 };
    if (bps >= 1e6) return { name: 'high', fwd: 5, rev: 4, dur: 1.4, op: 1 };
    if (bps >= 1e5) return { name: 'med', fwd: 4, rev: 3, dur: 1.9, op: 1 };
    if (bps >= 1e4) return { name: 'low', fwd: 3, rev: 2, dur: 2.6, op: 0.95 };
    if (bps > 0) return { name: 'trickle', fwd: 2, rev: 1, dur: 3.4, op: 0.85 };
    return { name: 'idle', fwd: 1, rev: 1, dur: 4.6, op: 0.55 };
  }

  function ensureDefs(svg) {
    if (svg.querySelector('#flow-glow')) return;
    var defs = svg.querySelector('defs') || svg.insertBefore(document.createElementNS(SVGNS, 'defs'), svg.firstChild);
    var f = document.createElementNS(SVGNS, 'filter');
    f.setAttribute('id', 'flow-glow');
    f.setAttribute('x', '-200%'); f.setAttribute('y', '-200%');
    f.setAttribute('width', '500%'); f.setAttribute('height', '500%');
    f.innerHTML = '<feGaussianBlur stdDeviation="2.6" result="b"/>' +
      '<feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge>';
    defs.appendChild(f);
  }

  function packet(color, pathD, dur, begin, reverse, op) {
    var g = document.createElementNS(SVGNS, 'g');
    g.setAttribute('opacity', String(op));
    var halo = document.createElementNS(SVGNS, 'circle');
    halo.setAttribute('r', '6.5');
    halo.setAttribute('fill', color);
    halo.setAttribute('filter', 'url(#flow-glow)');
    var core = document.createElementNS(SVGNS, 'circle');
    core.setAttribute('r', '2.8');
    core.setAttribute('fill', '#ffffff');
    g.appendChild(halo); g.appendChild(core);
    var am = document.createElementNS(SVGNS, 'animateMotion');
    am.setAttribute('path', pathD);
    am.setAttribute('dur', dur + 's');
    am.setAttribute('begin', begin + 's');
    am.setAttribute('repeatCount', 'indefinite');
    am.setAttribute('calcMode', 'linear');
    if (reverse) { am.setAttribute('keyPoints', '1;0'); am.setAttribute('keyTimes', '0;1'); }
    g.appendChild(am);
    return g;
  }

  function buildFlow(line, tier) {
    var d;
    if (line.tagName.toLowerCase() === 'path') d = line.getAttribute('d');   // polyline links (ai-egress)
    else {
      var x1 = +line.getAttribute('x1'), y1 = +line.getAttribute('y1');
      var x2 = +line.getAttribute('x2'), y2 = +line.getAttribute('y2');
      d = 'M' + x1 + ',' + y1 + ' L' + x2 + ',' + y2;
    }
    var color = line.getAttribute('stroke') || '#ffffff';
    var g = document.createElementNS(SVGNS, 'g');
    g.setAttribute('class', 'flow');
    g.setAttribute('data-flow-for', line.getAttribute('data-link'));
    g.setAttribute('pointer-events', 'none');
    var i;
    for (i = 0; i < tier.fwd; i++) g.appendChild(packet(color, d, tier.dur, (i * tier.dur / tier.fwd).toFixed(2), false, tier.op));
    var rdur = tier.dur * 1.15; // 回程略慢，避免双向光点同步重叠
    for (i = 0; i < tier.rev; i++) g.appendChild(packet(color, d, rdur.toFixed(2), (rdur / 2 + i * rdur / tier.rev).toFixed(2), true, tier.op * 0.8));
    return g;
  }

  function clearFlows() {
    document.querySelectorAll('g.flow[data-flow-for]').forEach(function (g) { g.remove(); });
    document.querySelectorAll('[data-link][data-flow-sig]').forEach(function (l) { l.removeAttribute('data-flow-sig'); });
  }

  function render(snap) {
    if (!snap) return;
    if (!enabled || reduceMotion) { clearFlows(); return; }
    var links = snap.links || {}, nodes = snap.nodes || {};
    Object.keys(FLOW_LINKS).forEach(function (lid) {
      var line = document.querySelector('line[data-link="' + lid + '"],path[data-link="' + lid + '"]');
      if (!line) return;
      var lk = links[lid] || {};
      var healthy = lk.tunnel === 'up' &&
        !(lk.bgp && ['established', 'static', 'n/a'].indexOf(String(lk.bgp).toLowerCase()) < 0);
      var existing = line.parentNode.querySelector('g.flow[data-flow-for="' + lid + '"]');
      if (!healthy) {
        if (existing) existing.remove();
        line.removeAttribute('data-flow-sig');
        line.removeAttribute('data-flow-tier');
        return;
      }
      var nd = nodes[FLOW_LINKS[lid]] || {};
      var tier = ONE_WAY[lid] ? LOG_TIER : tierFor(nd.traffic_bps);
      var sig = tier.name;
      if (existing && line.getAttribute('data-flow-sig') === sig) return; // 档位未变：不重建，动画不跳变
      if (existing) existing.remove();
      ensureDefs(line.ownerSVGElement);
      var g = buildFlow(line, tier);
      line.parentNode.insertBefore(g, line.nextSibling);
      line.setAttribute('data-flow-sig', sig);
      line.setAttribute('data-flow-tier', tier.name);
    });
  }

  // 顶栏开关
  var cb = document.querySelector('[data-flow-toggle]');
  if (cb) {
    cb.checked = enabled;
    if (reduceMotion) { cb.disabled = true; cb.parentNode.title = 'Disabled: system prefers reduced motion'; }
    cb.addEventListener('change', function () {
      enabled = cb.checked;
      try { localStorage.setItem(STORE_KEY, enabled ? '1' : '0'); } catch (e) {}
      if (enabled) { clearFlows(); render(LAST); } else clearFlows();
    });
  }

  window.addEventListener('topo:snapshot', function (e) { LAST = e.detail; render(LAST); });
  if (window.TOPO_LAST) { LAST = window.TOPO_LAST; render(LAST); }
})();
