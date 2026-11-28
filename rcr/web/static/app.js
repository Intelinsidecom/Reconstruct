(function () {
  "use strict";

  document.documentElement.classList.add("js");

  const header = document.querySelector(".site-header");
  const toggle = document.querySelector(".nav-toggle");
  const nav = document.querySelector("#primary-nav");

  function closeNavigation() {
    if (!header || !toggle) return;
    header.classList.remove("nav-open");
    toggle.setAttribute("aria-expanded", "false");
  }

  if (header && toggle && nav) {
    toggle.addEventListener("click", function () {
      const open = !header.classList.contains("nav-open");
      header.classList.toggle("nav-open", open);
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });

    nav.addEventListener("click", function (event) {
      if (event.target.closest("a")) closeNavigation();
    });

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape") {
        closeNavigation();
        toggle.focus();
      }
    });

    document.addEventListener("click", function (event) {
      if (!header.classList.contains("nav-open")) return;
      if (!header.contains(event.target)) closeNavigation();
    });

    window.addEventListener("resize", function () {
      if (window.innerWidth > 760) closeNavigation();
    });
  }

  let copyStatus = document.querySelector(".copy-status");
  if (!copyStatus) {
    copyStatus = document.createElement("span");
    copyStatus.className = "copy-status sr-only";
    copyStatus.setAttribute("aria-live", "polite");
    document.body.appendChild(copyStatus);
  }

  function fallbackCopy(text) {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.setAttribute("readonly", "");
    textarea.style.position = "fixed";
    textarea.style.opacity = "0";
    document.body.appendChild(textarea);
    textarea.select();
    const copied = document.execCommand("copy");
    textarea.remove();
    return copied;
  }

  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(text);
        return;
      } catch (_) {
        // Fall through to the selection-based fallback below.
      }
    }
    if (!fallbackCopy(text)) {
      throw new Error("copy is unavailable");
    }
  }

  const contributionForm = document.querySelector(
    'form[action="/contribute"]'
  );
  if (contributionForm) {
    const query = new URLSearchParams(window.location.search);
    const initialAddress = (query.get("addr") || "").trim();
    const launchValue = (query.get("launch") || "").trim().toLowerCase();
    const launchRequested = ["1", "true", "yes", "on"].includes(launchValue);
    const validAddress = !initialAddress
      || /^[0-9a-f]{8}$/i.test(initialAddress);
    const projectSelect = contributionForm.querySelector(
      'select[name="project"]'
    );
    const addressInput = contributionForm.querySelector(
      'input[name="addr"]'
    );
    let rejectedAddress = !validAddress;

    function selectedProject() {
      return (
        projectSelect ? projectSelect.value : query.get("project") || ""
      ).trim();
    }

    function protocolUrlFor(project, address) {
      const workQuery = new URLSearchParams();
      workQuery.set("project", project);
      if (address) workQuery.set("addr", address.toLowerCase());
      return `rcr://work?${workQuery.toString()}`;
    }

    function showLaunchNotice(protocolUrl) {
      let notice = document.querySelector(".protocol-launch-notice");
      if (!notice) {
        notice = document.createElement("div");
        notice.className = "notice neutral protocol-launch-notice";
        const title = document.createElement("b");
        title.textContent = "Native worker launch requested. ";
        const description = document.createTextNode(
          "The contribution guide stays open while your local RCR client " +
          "starts. If your browser does not ask for permission, use the " +
          "launch button. "
        );
        const launchLink = document.createElement("a");
        launchLink.className = "button primary protocol-launch-button";
        launchLink.setAttribute("data-protocol-launch", "");
        launchLink.textContent = "Open RCR Matching Client";
        notice.append(title, description, launchLink, document.createTextNode("."));
        contributionForm.insertAdjacentElement("afterend", notice);
      }
      const launchLink = notice.querySelector("[data-protocol-launch]");
      if (launchLink) launchLink.href = protocolUrl;
    }

    function launchProtocol(protocolUrl) {
      showLaunchNotice(protocolUrl);
      const heading = document.querySelector(".contribute-hero h1");
      if (heading) heading.textContent = "The client has been started.";
      window.location.href = protocolUrl;
    }

    if (addressInput) {
      addressInput.addEventListener("input", function () {
        rejectedAddress = false;
      });
    }

    // Launch directly from the trusted submit gesture. Browsers may suppress
    // automatic external-protocol navigation, but they permit it from this
    // user-initiated form action.
    contributionForm.addEventListener("submit", function (event) {
      const address = addressInput ? addressInput.value.trim() : "";
      if (rejectedAddress && !address) {
        event.preventDefault();
        return;
      }
      if (address && !/^[0-9a-f]{8}$/i.test(address)) {
        event.preventDefault();
        return;
      }
      const project = selectedProject();
      if (!project) return;
      event.preventDefault();
      launchProtocol(protocolUrlFor(project, address));
    });

    if (validAddress && (initialAddress || launchRequested)) {
      const project = (
        query.get("project") || selectedProject() || ""
      ).trim();
      if (project) {
        const protocolUrl = protocolUrlFor(project, initialAddress);
        showLaunchNotice(protocolUrl);

        // Let the contribution page paint before the operating system asks
        // the browser to launch the local native protocol handler. The visible
        // launch button remains available when a browser blocks this attempt.
        window.requestAnimationFrame(function () {
          window.setTimeout(function () {
            launchProtocol(protocolUrl);
          }, 0);
        });
      }
    }
  }

  document.querySelectorAll("[data-copy-target]").forEach(function (button) {
    button.addEventListener("click", async function () {
      const target = document.getElementById(button.dataset.copyTarget);
      if (!target) return;
      const text = target.textContent.trim();
      const original = button.textContent;
      try {
        await copyText(text);
        button.textContent = "Copied";
        copyStatus.textContent = "Command copied to the clipboard.";
        window.setTimeout(function () {
          button.textContent = original;
        }, 1400);
      } catch (_) {
        button.textContent = "Select manually";
        copyStatus.textContent = "Copy failed. Select the command text manually.";
        window.setTimeout(function () {
          button.textContent = original;
        }, 1800);
      }
    });
  });
})();
