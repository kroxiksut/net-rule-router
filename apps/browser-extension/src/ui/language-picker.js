import { api, tr } from './common.js';

const COMMON = [
  'ar', 'bg', 'bn', 'cs', 'da', 'de', 'de-AT', 'el', 'en', 'en-AU', 'en-CA',
  'en-GB', 'en-US', 'es', 'es-419', 'es-ES', 'et', 'fa', 'fi', 'fil', 'fr',
  'fr-CA', 'he', 'hi', 'hr', 'hu', 'id', 'it', 'ja', 'kk', 'ko', 'lt', 'lv',
  'ms', 'nb', 'nl', 'pl', 'pt', 'pt-BR', 'pt-PT', 'ro', 'ru', 'sk', 'sr',
  'sv', 'ta', 'th', 'tr', 'uk', 'ur', 'uz', 'vi', 'zh-Hans', 'zh-Hant',
];

export function languageCatalog(uiLocale, browserLanguages) {
  const display = new Intl.DisplayNames(uiLocale, { type: 'language' });
  const collator = new Intl.Collator(uiLocale);
  const tags = new Set(COMMON);
  for (const tag of browserLanguages) {
    try { tags.add(Intl.getCanonicalLocales(tag)[0]); } catch { /* Skip invalid browser locale. */ }
  }
  return [...tags].map(tag => ({ tag, label: display.of(tag) || tag }))
    .sort((a, b) => collator.compare(a.label, b.label));
}

export function setupLanguagePicker(form) {
  const input = form.elements.language;
  const picker = form.elements.languageChoice;
  const custom = form.querySelector('[data-custom-language]');
  const field = form.querySelector('[data-language-field]');
  for (const { tag, label } of languageCatalog(api.i18n.getUILanguage(), navigator.languages ?? [])) {
    const option = document.createElement('option');
    option.textContent = label;
    option.value = tag;
    picker.add(option, picker.options[picker.options.length - 1]);
  }
  const sync = () => {
    const manual = form.elements.languageMode.value === 'manual';
    const known = input.value !== 'custom' && Array.from(picker.options).some(option => option.value === input.value);
    picker.value = known ? input.value : 'custom';
    field.hidden = !manual;
    picker.disabled = !manual;
    custom.hidden = picker.value !== 'custom';
    input.disabled = !manual || custom.hidden;
    input.required = !input.disabled;
    picker.required = manual;
  };
  picker.addEventListener('change', () => {
    input.value = picker.value === 'custom' ? '' : picker.value;
    if (picker.value !== 'custom') sync();
    else {
      custom.hidden = false;
      input.disabled = false;
      input.required = true;
      input.focus();
    }
  });
  form.addEventListener('reset', () => queueMicrotask(sync));
  form.addEventListener('nrr-language-update', sync);
  sync();
}

export function languageName(tag) {
  try { return new Intl.DisplayNames(api.i18n.getUILanguage(), { type: 'language' }).of(tag) || tag; }
  catch { return tag; }
}
