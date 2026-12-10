(() => {
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if ("IntersectionObserver" in window && !reducedMotion) {
    document.documentElement.classList.add("motion-ready");
    const observer = new IntersectionObserver((entries, currentObserver) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          currentObserver.unobserve(entry.target);
        }
      });
    }, { threshold: 0.12 });
    document.querySelectorAll("[data-reveal]").forEach((element) => observer.observe(element));
  }

  const flowDemo = document.querySelector("[data-flow-demo]");
  if (flowDemo) {
    const buttons = flowDemo.querySelectorAll("[data-flow-step]");
    const heading = flowDemo.querySelector("[data-flow-heading]");
    const description = flowDemo.querySelector("[data-flow-copy]");
    const label = flowDemo.querySelector("[data-flow-label]");
    const status = flowDemo.querySelector("[data-flow-status]");

    buttons.forEach((button) => {
      button.addEventListener("click", () => {
        const step = button.dataset.flowStep;
        flowDemo.dataset.flowState = step;
        heading.textContent = button.dataset.copyHeading;
        description.textContent = button.dataset.copyDescription;
        status.textContent = button.dataset.recipientStatus;
        label.textContent = `STEP ${button.dataset.flowNumber} / ${step.toUpperCase()}`;

        buttons.forEach((item) => {
          const isActive = item === button;
          item.classList.toggle("is-active", isActive);
          item.setAttribute("aria-pressed", String(isActive));
        });
      });
    });
  }

  const fileInput = document.querySelector("[data-upload-input]");
  const fileSummary = document.querySelector("[data-upload-summary]");
  const dropZone = document.querySelector("[data-dropzone]");
  const dropTitle = document.querySelector("[data-drop-title]");
  const dropHint = document.querySelector("[data-drop-hint]");
  if (fileInput && fileSummary && dropZone && dropTitle && dropHint) {
    const maxBytes = Number(fileInput.dataset.maxBytes);
    const allowedExtensions = fileInput.accept
      .split(",")
      .map((extension) => extension.trim().replace(".", "").toLowerCase());

    const showSelection = () => {
      const [file] = fileInput.files;
      fileInput.setCustomValidity("");

      if (!file) {
        dropZone.dataset.state = "empty";
        dropTitle.textContent = "Drop a file here";
        dropHint.textContent = "or browse your device";
        fileSummary.textContent = "Your file stays private until you choose to share it.";
        return;
      }

      const extension = file.name.split(".").pop().toLowerCase();
      if (!allowedExtensions.includes(extension)) {
        dropZone.dataset.state = "invalid";
        dropTitle.textContent = "This file type is not supported";
        dropHint.textContent = "Choose one of the listed formats.";
        fileSummary.textContent = "Choose PDF, TXT, PNG, JPG, DOCX, XLSX or PPTX.";
        fileInput.setCustomValidity("Choose a supported file type.");
        return;
      }

      if (file.size > maxBytes) {
        dropZone.dataset.state = "invalid";
        dropTitle.textContent = "This file is larger than 15 MB";
        dropHint.textContent = "Choose a smaller file to continue.";
        fileSummary.textContent = "The maximum upload size is 15 MB.";
        fileInput.setCustomValidity("Choose a file smaller than 15 MB.");
        return;
      }

      const size = file.size < 1024 * 1024
        ? `${Math.ceil(file.size / 1024)} KB`
        : `${(file.size / (1024 * 1024)).toFixed(1)} MB`;
      dropZone.dataset.state = "ready";
      dropTitle.textContent = file.name;
      dropHint.textContent = `${size} · Ready for private upload`;
      fileSummary.textContent = "Selected for private upload. You can change this file before uploading.";
    };

    fileInput.addEventListener("change", () => {
      showSelection();
    });

    if (dropZone) {
      dropZone.addEventListener("dragover", (event) => {
        event.preventDefault();
        if (event.dataTransfer && Array.from(event.dataTransfer.types).includes("Files")) {
          dropZone.dataset.state = "dragging";
        }
      });

      dropZone.addEventListener("dragleave", (event) => {
        if (!event.relatedTarget || !dropZone.contains(event.relatedTarget)) {
          dropZone.dataset.state = fileInput.files.length ? "ready" : "empty";
        }
      });

      dropZone.addEventListener("drop", (event) => {
        event.preventDefault();
        const [file] = event.dataTransfer.files;
        if (!file) return;

        if (typeof DataTransfer === "undefined") {
          dropZone.dataset.state = "invalid";
          fileSummary.textContent = "Could not attach the dropped file. Use the browse option instead.";
          return;
        }

        const transfer = new DataTransfer();
        transfer.items.add(file);
        fileInput.files = transfer.files;
        showSelection();
      });
    }
  }
})();
