'use strict';

const severeAbuseTerms = [
  'nigger',
  'nigga',
  'kike',
  'chink',
  'gook',
  'spic',
  'wetback',
  'faggot',
  'dyke',
  'tranny'
];

const severeAbuseMatchers = severeAbuseTerms.map(term => new RegExp(
  `(?:^|[^a-z0-9])${term.split('').join('[^a-z0-9]*')}(?:$|[^a-z0-9])`
));

const threatMatchers = [
  /\b(?:i will|i am going to|i m going to|i ll|i am gonna|i m gonna)\s+(?:kill|murder|hurt|rape)\s+(?:you|yourself|your family|your friend|your friends|your child|your children|them|him|her)\b/,
  /\b(?:go|you should|you need to)\s+(?:kill|hurt)\s+yourself\b/,
  /\byou (?:should|deserve to) die\b/,
  /\b(?:all|every)\s+(?:black people|white people|asian people|jewish people|muslim people|christian people|hindu people|gay people|trans people|immigrants|refugees)\s+(?:should|must|deserve to)\s+(?:die|be killed)\b/
];

function normalizeMessage(message) {
  return String(message)
    .normalize('NFKD')
    .replace(/\p{M}/gu, '')
    .toLowerCase()
    .replace(/[013457@$]/g, character => ({
      '0': 'o',
      '1': 'i',
      '3': 'e',
      '4': 'a',
      '5': 's',
      '7': 't',
      '@': 'a',
      '$': 's'
    })[character])
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

function isDisallowedMessage(message) {
  const normalized = normalizeMessage(message);
  return severeAbuseMatchers.some(pattern => pattern.test(normalized))
    || threatMatchers.some(pattern => pattern.test(normalized));
}

if (typeof module === 'object' && module.exports) {
  module.exports = {isDisallowedMessage};
} else {
  window.SecureChatModeration = {isDisallowedMessage};
}
