var guardedSnapshots = {};
var legacySubMod = subMod;

subMod = function (content, clientType) {
  var stamp = /^x-home-snapshot:[ \t]*(h[0-9a-f]{64})[ \t]*\r?$/m.exec(content);
  if (!stamp || clientType !== "clash") return legacySubMod(content, clientType);
  var raw = content.replace(/^x-home-snapshot:[^\r\n]*\r?\n/m, "");
  var wire = guardedSnapshots[stamp[1]];
  if (!wire) return raw;
  var now = Date.now(), nodeUntil = wire[2], groupUntil = wire[3];
  var nodes = wire[0].filter(function (node) { return now < nodeUntil[node.name]; });
  var names;
  // Close the dependency graph before deriving any group, including hand selection.
  while (true) {
    names = Object.create(null);
    nodes.forEach(function (node) { names[node.name] = true; });
    var kept = nodes.filter(function (node) {
      return !node["dialer-proxy"] || names[node["dialer-proxy"]];
    });
    if (kept.length === nodes.length) break;
    nodes = kept;
  }
  var groups = wire[1].map(function (group) {
    var expiry = Object.prototype.hasOwnProperty.call(groupUntil, group.name) ? groupUntil[group.name] : {};
    var members = group.proxies.filter(function (name) {
      return (!Object.prototype.hasOwnProperty.call(nodeUntil, name) || names[name]) &&
        (!Object.prototype.hasOwnProperty.call(expiry, name) || now < expiry[name]);
    });
    return Object.assign({}, group, {proxies: members.length ? members : ["REJECT"]});
  });
  while (true) {
    var disabled = Object.create(null), changed = false;
    groups.forEach(function (group) {
      if (group.proxies.length === 1 && group.proxies[0] === "REJECT") disabled[group.name] = true;
    });
    groups.forEach(function (group) {
      var viable = group.proxies.filter(function (name) { return !disabled[name]; });
      if (viable.length !== group.proxies.length) {
        group.proxies = viable.length ? viable : ["REJECT"];
        changed = true;
      }
    });
    if (!changed) break;
  }
  var proxyBlock = /^proxies:[ \t]*\[\][ \t]*\r?$/m;
  var groupBlock = /^proxy-groups:[^\r\n]*\r?\n(?:(?:[ \t]|-)[^\r\n]*\r?\n)*/m;
  if (!proxyBlock.test(raw) || !groupBlock.test(raw)) return raw;
  return raw.replace(proxyBlock, function () { return "proxies: " + JSON.stringify(nodes); })
    .replace(groupBlock, function () { return "proxy-groups: " + JSON.stringify(groups) + "\n"; });
};
