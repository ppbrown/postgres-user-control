const roleForm = document.querySelector("#role-form");

const temporaryNotice = document.querySelector("[data-temporary-notice]");
if (temporaryNotice) {
  window.setTimeout(() => { temporaryNotice.remove(); }, 5000);
}

if (roleForm) {
  const roleSelects = [...roleForm.querySelectorAll("select[data-original]")];
  const saveButton = roleForm.querySelector('button[type="submit"]');
  const resetButton = roleForm.querySelector("#reset-roles");

  const updateSaveButton = () => {
    saveButton.disabled = !roleSelects.some((select) => select.value !== select.dataset.original);
  };

  roleForm.addEventListener("change", updateSaveButton);
  resetButton.addEventListener("click", () => {
    roleSelects.forEach((select) => { select.value = select.dataset.original; });
    updateSaveButton();
  });
  window.addEventListener("pageshow", updateSaveButton);
  updateSaveButton();
}

const addUserForm = document.querySelector("#add-user-form");

if (addUserForm) {
  const username = addUserForm.querySelector("#user-local");
  const roleSelects = [...addUserForm.querySelectorAll("select[data-add-role]")];
  const addButton = addUserForm.querySelector("#add-user-submit");

  const updateAddButton = () => {
    const validUsername = /^[A-Za-z]+$/.test(username.value);
    const hasEnabledRole = roleSelects.some((select) => select.value !== "none");
    addButton.disabled = !(validUsername && hasEnabledRole);
  };

  addUserForm.addEventListener("input", updateAddButton);
  addUserForm.addEventListener("change", updateAddButton);
  window.addEventListener("pageshow", updateAddButton);
  updateAddButton();
}
