import { normalizeTimezone } from '../site-timezone.js';

export function zoneCatalog(zones = Intl.supportedValuesOf('timeZone')) {
  return [...new Set(['UTC', ...zones])].map(value => ({
    value, label: value.split('/').at(-1).replaceAll('_', ' '),
  })).sort((a, b) => a.label.localeCompare(b.label));
}

export function timezonePreview(value, locale, date = new Date()) {
  if (!value) return '';
  try {
    const timeZone = normalizeTimezone(value);
    return new Intl.DateTimeFormat(locale, {
      timeZone, hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZoneName: 'longOffset',
    }).format(date);
  } catch {
    return '';
  }
}

export function setupTimezonePicker(input, choices) {
  input.addEventListener('focus', () => {
    for (const zone of zoneCatalog()) {
      const option = document.createElement('option');
      option.value = zone.value;
      option.label = zone.label;
      choices.append(option);
    }
  }, { once: true });
}
