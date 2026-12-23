// A print job's title can hold the document's own text: Notepad names an unsaved
// document after its first line. Card numbers (13 to 19 digits, Luhn-valid,
// published test numbers included) keep only their last four digits, before the
// title reaches print_events, incidents or alerts. Same rule as the agent's
// PrintTitleMasker.cs; needed here for agents that do not mask yet.
//
// Notepad also cuts a long first line, so a title can end inside a card number.
// 9 to 15 digits that start like a card and stand where the title was cut (its
// end, or before the program name) are masked whole: they cannot be verified.
'use strict';

const CANDIDATE = /(?<![0-9])[0-9](?:[ -]?[0-9]){12,18}(?![0-9])/g;

const CUT = /(?<![0-9][ -]?)(?:[3-6]|2(?=[2-7]))(?:[ -]?[0-9]){8,14}(?![0-9])(?=[ .…]*(?:$| - ))/g;

function luhn(digits) {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1 && (d *= 2) > 9) d -= 9;
    sum += d;
  }
  return sum % 10 === 0;
}

const maskTitle = (title) => (typeof title !== 'string' ? title : title.replace(CANDIDATE, (found) => {
  const digits = found.replace(/[ -]/g, '');
  return luhn(digits) ? `**** ${digits.slice(-4)}` : found;
}).replace(CUT, '****'));

module.exports = { maskTitle };
