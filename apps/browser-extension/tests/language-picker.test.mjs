import assert from 'node:assert/strict';
import test from 'node:test';
import { languageCatalog } from '../src/ui/language-picker.js';

test('the language list displays regional choices and preserves browser languages outside the preset list', () => {
  const choices = languageCatalog('ru', ['fr-ca', 'is-IS', 'en', '_invalid']);
  const canadianFrench = choices.find(choice => choice.tag === 'fr-CA');
  assert.ok(canadianFrench);
  assert.notEqual(canadianFrench.label, canadianFrench.tag);
  assert.ok(choices.some(choice => choice.tag === 'is-IS'));
  assert.equal(choices.filter(choice => choice.tag === 'fr-CA').length, 1);
  assert.ok(choices.every(choice => choice.tag !== '_invalid'));
});
