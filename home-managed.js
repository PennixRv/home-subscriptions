function filterNode() {
  // These candidates carry a complete, previously validated native node snapshot.
  return [];
}

function subMod(content, clientType) {
  if (clientType !== "clash") return content;
  var now = Date.now();
  var data = /^x-home-preferred:([^\n]*)\n((?:[ \t]+[^\n]*\n)*)/m;
  var match = data.exec(content);

  var names = [];
  var rows = /^\s+([DL]\|[A-Z]{2}\|[1-9]\d*):\s*(\d+)\s*$/gm;
  var row;
  if (match) {
    while ((row = rows.exec(match[2])) !== null) {
      if (Number(row[2]) >= now) names.push(row[1]);
    }
  }
  var output = content.replace(data, "");
  if (!names.length) {
    output = output
      .replace(/^[ \t]+- __HOME_PREFERRED_GROUP__\r?\n/m, "")
      .replace(/^([ \t]+)- __HOME_PREFERRED__$/m, "$1- REJECT");
  } else {
    // yaml.v3 renders these unique template sentinels as unquoted list items.
    output = output
      .replace(/^([ \t]+)- __HOME_PREFERRED_GROUP__$/m, "$1- 家庭优选")
      .replace(/^([ \t]+)- __HOME_PREFERRED__$/m, function (_, indent) {
        return names.map(function (name) { return indent + "- " + name; }).join("\n");
      });
  }

  var telegram = [];
  output = output.replace(/^x-home-telegram:[ \t]*([^\r\n]*)\r?\n/m, function (_, value) {
    value.split(",").forEach(function (item) {
      var match = /^([DL]\|[A-Z]{2}\|[1-9]\d*)\|(\d+)$/.exec(item);
      if (match && Number(match[2]) >= now) telegram.push(match[1]);
    });
    return "";
  });
  return output.replace(/^([ \t]+)- __HOME_TELEGRAM__\r?\n/m, function (_, indent) {
    return telegram.map(function (name) { return indent + "- " + name + "\n"; }).join("");
  });
}
