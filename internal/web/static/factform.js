/* Fact form on /hosts/{name}/facts. It only shows and hides fields. The server
 * checks every value again, and the form works without this script. */
(function () {
  "use strict";

  function init() {
    var key = document.getElementById("fact-key");
    var val = document.getElementById("fact-value");
    var days = document.getElementById("fact-days");
    if (!key || !val || !days) return;
    var form = key.form;
    var never = form.elements.never_expires;
    var customKey = form.querySelector('[data-fact="custom-key"]');
    var valueSelect = form.querySelector('[data-fact="value-select"]');
    var valueText = form.querySelector('[data-fact="value-text"]');

    function update() {
      var custom = key.value === "custom";
      var none = key.value === "";
      var opt = key.options[key.selectedIndex];
      var allowed = custom || none || !opt ? [] : (opt.getAttribute("data-values") || "").split(" ").filter(Boolean);
      var fixed = allowed.length > 0;
      customKey.hidden = !custom;
      valueSelect.hidden = !fixed;
      valueText.hidden = fixed;
      Array.prototype.forEach.call(val.options, function (o) {
        var ok = o.value === "" ? !fixed : allowed.indexOf(o.value) >= 0;
        o.hidden = !ok;
        o.disabled = !ok;
      });
      // a value that this key does not allow is dropped; a fixed list needs a value
      // no fact chosen: no value is filled in
      if (fixed && allowed.indexOf(val.value) < 0) val.value = none ? "" : allowed[0];
      if (!fixed) val.value = "";
      days.disabled = !!(never && never.checked);
      if (days.disabled) days.value = "";
    }

    key.addEventListener("change", update);
    if (never) never.addEventListener("change", update);
    update();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
