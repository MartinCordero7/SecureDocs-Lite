"use strict";

const menuToggle = document.querySelector(".menu-toggle");

if (menuToggle) {
  const menu = document.getElementById(menuToggle.getAttribute("aria-controls"));
  const mobile = window.matchMedia("(max-width: 63.99rem)");

  function setMenu(open) {
    menu.hidden = !open;
    menuToggle.setAttribute("aria-expanded", String(open));
  }

  function updateMenu() {
    menuToggle.hidden = !mobile.matches;
    setMenu(!mobile.matches);
  }

  updateMenu();
  mobile.addEventListener("change", updateMenu);
  menuToggle.addEventListener("click", () => setMenu(menu.hidden));
  menu.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && mobile.matches) {
      setMenu(false);
      menuToggle.focus();
    }
  });
  menu.querySelectorAll("a").forEach((link) => {
    link.addEventListener("click", () => {
      if (mobile.matches) {
        setMenu(false);
        menuToggle.focus();
      }
    });
  });
}

function searchText(value) {
  return value.toLocaleLowerCase("es").normalize("NFD").replace(/\p{Mark}/gu, "");
}

document.querySelectorAll("[data-filter-target]").forEach((input) => {
  const target = input.dataset.filterTarget;
  const rows = Array.from(document.getElementById(target).rows);
  const status = document.querySelector(`[data-filter-status="${target}"]`);

  function updateFilter() {
    const query = searchText(input.value.trim());
    let visible = 0;
    for (const row of rows) {
      row.hidden = !searchText(row.textContent).includes(query);
      visible += Number(!row.hidden);
    }
    status.hidden = !query;
    status.textContent = visible ? `Se muestran ${visible} de ${rows.length} resultados.` : "No hay coincidencias.";
  }

  input.closest("label").hidden = false;
  input.addEventListener("input", updateFilter);
  updateFilter();
});

document.querySelectorAll("form[data-confirm]").forEach((form) => {
  form.addEventListener("submit", (event) => {
    if (!window.confirm(form.dataset.confirm)) {
      event.preventDefault();
    }
  });
});

document.querySelectorAll("[data-copy]").forEach((button) => {
  const target = document.getElementById(button.dataset.copy);
  const status = document.querySelector(`[data-copy-status="${target.id}"]`);

  button.hidden = false;
  button.addEventListener("click", async () => {
    if (navigator.clipboard) {
      try {
        await navigator.clipboard.writeText(target.textContent.trim());
        status.textContent = "Huella copiada.";
        return;
      } catch {
        // Offer manual copying when the browser blocks clipboard access.
      }
    }
    const selection = window.getSelection();
    if (selection) {
      const range = document.createRange();
      range.selectNodeContents(target);
      selection.removeAllRanges();
      selection.addRange(range);
    }
    status.textContent = "Selecciona y copia la huella SHA-256.";
  });
});
