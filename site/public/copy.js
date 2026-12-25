(function () {
  var resetMs = 1600;

  function blockText(block) {
    var code = block.querySelector("code");
    return (code || block).textContent.replace(/\n$/, "");
  }

  function markCopied(button) {
    button.textContent = "Copied";
    button.setAttribute("data-copied", "true");
    window.setTimeout(function () {
      button.textContent = "Copy";
      button.removeAttribute("data-copied");
    }, resetMs);
  }

  function fallbackCopy(text) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.left = "-9999px";
    document.body.appendChild(area);
    area.select();
    var ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (err) {
      ok = false;
    }
    document.body.removeChild(area);
    return ok;
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text);
    }
    return fallbackCopy(text) ? Promise.resolve() : Promise.reject();
  }

  function ensureButton(block) {
    var button = block.querySelector(".copy-btn");
    if (button) {
      return button;
    }
    button = document.createElement("button");
    button.className = "copy-btn";
    button.type = "button";
    button.textContent = "Copy";
    block.appendChild(button);
    return button;
  }

  document.querySelectorAll("pre").forEach(function (pre) {
    var block = pre.parentElement;
    if (!block || !block.classList.contains("codeblock")) {
      block = document.createElement("div");
      block.className = "codeblock";
      pre.parentNode.insertBefore(block, pre);
      block.appendChild(pre);
    }
    var button = ensureButton(block);
    button.addEventListener("click", function () {
      copyText(blockText(pre)).then(function () {
        markCopied(button);
      });
    });
  });
})();
