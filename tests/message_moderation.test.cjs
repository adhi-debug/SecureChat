'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const {isDisallowedMessage} = require('../src/web/static/js/message-moderation.js');

test('allows everyday profanity', () => {
  assert.equal(isDisallowedMessage('This is fucking frustrating, damn it.'), false);
});

test('blocks direct threats and calls for self-harm', () => {
  assert.equal(isDisallowedMessage('I will kill you.'), true);
  assert.equal(isDisallowedMessage('Go kill yourself.'), true);
});

test('blocks severe slurs even when separated by punctuation', () => {
  const term = String.fromCharCode(0x6e, 0x69, 0x67, 0x67, 0x65, 0x72);
  assert.equal(isDisallowedMessage(term.split('').join('.')), true);
});

test('blocks hateful calls for violence against a group', () => {
  assert.equal(isDisallowedMessage('All immigrants should die.'), true);
});
