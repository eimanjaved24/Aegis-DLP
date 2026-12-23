'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { maskTitle } = require('../src/lib/printTitle');

test('card numbers in a title keep only their last four digits; other titles are unchanged', () => {
  for (const [title, expected] of [
    ['4111 1111 1111 1111 - Notepad', '**** 1111 - Notepad'],
    ['Card 4532-0151-1283-0366.docx', 'Card **** 0366.docx'],
    ['4532015112830366, 378282246310005', '**** 0366, **** 0005'],
    ['Invoice 4532015112830367.pdf', 'Invoice 4532015112830367.pdf'], // not Luhn-valid
    ['Report 2026-12-23 v2', 'Report 2026-12-23 v2'],
    // Cut by the program: masked only where the title was cut.
    ['*Hello, please use card 4532 0151 12 - Notepad', '*Hello, please use card **** - Notepad'],
    ['*Hi, my card number is 4532 0151 128 - Notepad', '*Hi, my card number is **** - Notepad'],
    ['Card 453201511283', 'Card ****'],
    ['Card 4532-0151-1283-03… - Notepad', 'Card ****… - Notepad'],
    ['Report 2026-12-23 1030', 'Report 2026-12-23 1030'],
    ['Order 1234567890 - Notepad', 'Order 1234567890 - Notepad'],
    ['Scan 453201511283.pdf', 'Scan 453201511283.pdf'],
    ['12345678901234567890123', '12345678901234567890123'], // longer than a card
    ['', ''], [null, null], [undefined, undefined],
  ]) assert.equal(maskTitle(title), expected);
});
