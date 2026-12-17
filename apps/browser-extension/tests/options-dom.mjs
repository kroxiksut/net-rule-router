export function attachLanguageControls(form, node) {
  const picker = node(`${form.id}-language-choice`);
  picker.options = [{ value: '' }, { value: 'custom' }];
  picker.add = (option, before) => picker.options.splice(picker.options.indexOf(before), 0, option);
  form.elements.languageChoice = picker;
  form.querySelector = selector => node(`${form.id}-${selector}`);
  form.elements.languageMode.querySelector = selector => node(`${form.id}-${selector}`);
  form.dispatchEvent = () => {};
}
