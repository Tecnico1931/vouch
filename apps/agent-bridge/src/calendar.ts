export interface BusyInterval {
  startMs: number;
  endMs: number;
}

export interface EvaluateSlotsOptions {
  quietStartHour?: number;
  quietEndHour?: number;
  blockedDays?: string[];
  referenceNow?: Date;
}

export interface EvaluateSlotsResult {
  availableSlotIds: string[];
  busySlotIds: string[];
  notes: string;
}

const MS_PER_MINUTE = 60_000;
const MS_PER_HOUR = 60 * MS_PER_MINUTE;
const MS_PER_DAY = 24 * MS_PER_HOUR;
const DEFAULT_SLOT_DURATION_MS = 2 * MS_PER_HOUR;

const DAY_NAME_TO_INDEX: Record<string, number> = {
  sun: 0,
  sunday: 0,
  mon: 1,
  monday: 1,
  tue: 2,
  tues: 2,
  tuesday: 2,
  wed: 3,
  weds: 3,
  wednesday: 3,
  thu: 4,
  thur: 4,
  thurs: 4,
  thursday: 4,
  fri: 5,
  friday: 5,
  sat: 6,
  saturday: 6,
};

const MONTH_NAME_TO_INDEX: Record<string, number> = {
  jan: 0,
  january: 0,
  feb: 1,
  february: 1,
  mar: 2,
  march: 2,
  apr: 3,
  april: 3,
  may: 4,
  jun: 5,
  june: 5,
  jul: 6,
  july: 6,
  aug: 7,
  august: 7,
  sep: 8,
  sept: 8,
  september: 8,
  oct: 9,
  october: 9,
  nov: 10,
  november: 10,
  dec: 11,
  december: 11,
};

interface ParsedIcsTime {
  ms: number;
  isAllDay: boolean;
}

function zonedDateTimeToEpochMs(
  year: number,
  monthIndex: number,
  day: number,
  hour: number,
  minute: number,
  second: number,
  tzid?: string
): number {
  if (!tzid) {
    return new Date(year, monthIndex, day, hour, minute, second, 0).getTime();
  }
  try {
    const utcGuess = Date.UTC(year, monthIndex, day, hour, minute, second, 0);
    const formatter = new Intl.DateTimeFormat('en-US', {
      timeZone: tzid,
      hour12: false,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
    const parts = formatter.formatToParts(new Date(utcGuess));
    const lookup = (type: string) => Number(parts.find((p) => p.type === type)?.value ?? '0');
    const zonedHour = lookup('hour') === 24 ? 0 : lookup('hour');
    const asUtc = Date.UTC(
      lookup('year'),
      lookup('month') - 1,
      lookup('day'),
      zonedHour,
      lookup('minute'),
      lookup('second'),
      0
    );
    const offsetMs = asUtc - utcGuess;
    return utcGuess - offsetMs;
  } catch {
    return new Date(year, monthIndex, day, hour, minute, second, 0).getTime();
  }
}

function parseIcsDateValue(rawValue: string, paramsRaw: string): ParsedIcsTime | null {
  const value = rawValue.trim();
  const tzMatch = paramsRaw.match(/(?:^|;)TZID=([^;]+)/i);
  const tzid = tzMatch ? tzMatch[1].replace(/^"|"$/g, '').trim() : undefined;

  // UTC datetime: YYYYMMDDTHHMMSSZ
  const utcMatch = value.match(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/i);
  if (utcMatch) {
    const [, y, mo, d, h, mi, s] = utcMatch;
    return {
      ms: Date.UTC(Number(y), Number(mo) - 1, Number(d), Number(h), Number(mi), Number(s), 0),
      isAllDay: false,
    };
  }

  // Local or TZID datetime: YYYYMMDDTHHMMSS
  const localMatch = value.match(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})$/i);
  if (localMatch) {
    const [, y, mo, d, h, mi, s] = localMatch;
    return {
      ms: zonedDateTimeToEpochMs(
        Number(y),
        Number(mo) - 1,
        Number(d),
        Number(h),
        Number(mi),
        Number(s),
        tzid
      ),
      isAllDay: false,
    };
  }

  // All-day date: YYYYMMDD
  const dateMatch = value.match(/^(\d{4})(\d{2})(\d{2})$/);
  if (dateMatch) {
    const [, y, mo, d] = dateMatch;
    return {
      ms: new Date(Number(y), Number(mo) - 1, Number(d), 0, 0, 0, 0).getTime(),
      isAllDay: true,
    };
  }

  return null;
}

function parseIcsDurationMs(rawValue: string): number | null {
  const value = rawValue.trim().toUpperCase();
  const match = value.match(/^([+-])?P(?:(\d+)W|(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?)$/);
  if (!match) return null;
  const sign = match[1] === '-' ? -1 : 1;
  const weeks = match[2] ? Number(match[2]) : 0;
  const days = match[3] ? Number(match[3]) : 0;
  const hours = match[4] ? Number(match[4]) : 0;
  const minutes = match[5] ? Number(match[5]) : 0;
  const seconds = match[6] ? Number(match[6]) : 0;
  const totalMs =
    weeks * 7 * MS_PER_DAY +
    days * MS_PER_DAY +
    hours * MS_PER_HOUR +
    minutes * MS_PER_MINUTE +
    seconds * 1000;
  return sign * totalMs;
}

function mergeBusyIntervals(intervals: BusyInterval[]): BusyInterval[] {
  if (intervals.length <= 1) return intervals;
  const sorted = [...intervals].sort((a, b) => a.startMs - b.startMs || a.endMs - b.endMs);
  const merged: BusyInterval[] = [sorted[0]];
  for (let i = 1; i < sorted.length; i += 1) {
    const current = sorted[i];
    const last = merged[merged.length - 1];
    if (current.startMs <= last.endMs) {
      if (current.endMs > last.endMs) {
        last.endMs = current.endMs;
      }
    } else {
      merged.push({ startMs: current.startMs, endMs: current.endMs });
    }
  }
  return merged;
}

/**
 * Privacy-by-construction ICS free/busy parser.
 * Parses ONLY VEVENT timing & transparency fields (DTSTART, DTEND, DURATION, TRANSP, STATUS).
 * NEVER reads, stores, or returns SUMMARY, DESCRIPTION, LOCATION, or attendee metadata.
 */
export function parseIcsBusyIntervals(
  icsText: string,
  windowStartMs?: number,
  windowEndMs?: number
): BusyInterval[] {
  if (!icsText) return [];
  // RFC 5545 line unfolding: CRLF/LF followed by a single space or tab
  const unfolded = icsText.replace(/\r?\n[ \t]/g, '');
  const lines = unfolded.split(/\r?\n/);

  const intervals: BusyInterval[] = [];
  let inEvent = false;
  let dtStart: ParsedIcsTime | null = null;
  let dtEnd: ParsedIcsTime | null = null;
  let durationMs: number | null = null;
  let transp: string | null = null;
  let status: string | null = null;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    const upper = line.toUpperCase();

    if (upper === 'BEGIN:VEVENT') {
      inEvent = true;
      dtStart = null;
      dtEnd = null;
      durationMs = null;
      transp = null;
      status = null;
      continue;
    }

    if (upper === 'END:VEVENT') {
      if (inEvent && dtStart) {
        const isCancelled = status?.toUpperCase() === 'CANCELLED';
        const isTransparent = transp?.toUpperCase() === 'TRANSPARENT';

        if (!isCancelled && !isTransparent) {
          const startMs = dtStart.ms;
          let endMs: number;
          if (dtEnd) {
            endMs = dtEnd.ms;
          } else if (durationMs !== null) {
            endMs = startMs + durationMs;
          } else {
            endMs = startMs + (dtStart.isAllDay ? MS_PER_DAY : MS_PER_HOUR);
          }

          if (endMs > startMs) {
            const withinWindow =
              (windowEndMs === undefined || startMs < windowEndMs) &&
              (windowStartMs === undefined || endMs > windowStartMs);
            if (withinWindow) {
              intervals.push({ startMs, endMs });
            }
          }
        }
      }
      inEvent = false;
      continue;
    }

    if (!inEvent) continue;

    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) continue;
    const left = line.slice(0, colonIdx);
    const value = line.slice(colonIdx + 1);
    const semiIdx = left.indexOf(';');
    const propName = (semiIdx >= 0 ? left.slice(0, semiIdx) : left).trim().toUpperCase();
    const paramsRaw = semiIdx >= 0 ? left.slice(semiIdx + 1) : '';

    if (propName === 'DTSTART') {
      dtStart = parseIcsDateValue(value, paramsRaw);
    } else if (propName === 'DTEND') {
      dtEnd = parseIcsDateValue(value, paramsRaw);
    } else if (propName === 'DURATION') {
      durationMs = parseIcsDurationMs(value);
    } else if (propName === 'TRANSP') {
      transp = value.trim();
    } else if (propName === 'STATUS') {
      status = value.trim();
    }
    // Intentionally ignore SUMMARY, DESCRIPTION, LOCATION, ATTENDEE, etc.
  }

  return mergeBusyIntervals(intervals);
}

export async function fetchIcsBusyIntervals(
  icsUrl: string,
  fetchImpl?: typeof fetch
): Promise<BusyInterval[]> {
  const normalizedUrl = icsUrl.trim().replace(/^webcal:\/\//i, 'https://');
  const parsed = new URL(normalizedUrl);
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported ICS calendar URL protocol: ${parsed.protocol}`);
  }
  const fetchFn = fetchImpl ?? globalThis.fetch.bind(globalThis);
  const res = await fetchFn(parsed.toString(), {
    method: 'GET',
    headers: { accept: 'text/calendar, text/plain;q=0.9, */*;q=0.1' },
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch ICS calendar (${res.status} ${res.statusText})`);
  }
  const text = await res.text();
  return parseIcsBusyIntervals(text);
}

interface ParsedClockTime {
  hour: number;
  minute: number;
}

function parseClockTime(raw: string): ParsedClockTime | null {
  const match = raw
    .trim()
    .match(/(\d{1,2})(?::(\d{2}))?\s*(am|pm)?/i);
  if (!match) return null;
  let hour = Number(match[1]);
  const minute = match[2] ? Number(match[2]) : 0;
  const meridiem = match[3]?.toLowerCase();

  if (minute < 0 || minute > 59) return null;
  if (meridiem) {
    if (hour < 1 || hour > 12) return null;
    if (meridiem === 'am') {
      hour = hour === 12 ? 0 : hour;
    } else {
      hour = hour === 12 ? 12 : hour + 12;
    }
  } else if (hour < 0 || hour > 23) {
    return null;
  }

  return { hour, minute };
}

function extractTimeWindowFromText(text: string): {
  start: ParsedClockTime;
  end: ParsedClockTime | null;
} | null {
  // Range like "7:00 PM - 9:30 PM", "7-9pm", "19:00-21:00"
  const rangeMatch = text.match(
    /\b(\d{1,2}(?::\d{2})?\s*(?:am|pm)?)\s*(?:-|–|to)\s*(\d{1,2}(?::\d{2})?\s*(?:am|pm)?)\b/i
  );
  if (rangeMatch) {
    let startStr = rangeMatch[1].trim();
    const endStr = rangeMatch[2].trim();
    const endMeridiem = endStr.match(/(am|pm)$/i)?.[1];
    if (endMeridiem && !/(am|pm)$/i.test(startStr) && !startStr.includes(':')) {
      startStr = `${startStr}${endMeridiem}`;
    } else if (endMeridiem && !/(am|pm)$/i.test(startStr)) {
      const startHourOnly = Number(startStr.split(':')[0]);
      if (startHourOnly >= 1 && startHourOnly <= 12) {
        startStr = `${startStr} ${endMeridiem}`;
      }
    }
    const start = parseClockTime(startStr);
    const end = parseClockTime(endStr);
    if (start && end) return { start, end };
  }

  // Explicit single time with colon or am/pm: "7:00 PM", "19:00", "7pm"
  const singleMatch = text.match(/\b(\d{1,2}:\d{2}\s*(?:am|pm)?|\d{1,2}\s*(?:am|pm))\b/i);
  if (singleMatch) {
    const start = parseClockTime(singleMatch[1]);
    if (start) return { start, end: null };
  }

  // Heuristic named times of day
  const lower = text.toLowerCase();
  if (/\bnoon\b|\blunch\b/.test(lower)) return { start: { hour: 12, minute: 0 }, end: null };
  if (/\bmorning\b|\bbreakfast\b/.test(lower)) return { start: { hour: 9, minute: 0 }, end: null };
  if (/\bbrunch\b/.test(lower)) return { start: { hour: 11, minute: 0 }, end: null };
  if (/\bafternoon\b/.test(lower)) return { start: { hour: 14, minute: 0 }, end: null };
  if (/\bdinner\b|\bevening\b/.test(lower)) return { start: { hour: 19, minute: 0 }, end: null };
  if (/\bnight\b/.test(lower)) return { start: { hour: 20, minute: 0 }, end: null };

  return null;
}

function buildWindowFromDateAndClock(
  year: number,
  monthIndex: number,
  day: number,
  start: ParsedClockTime,
  end: ParsedClockTime | null
): { startMs: number; endMs: number } {
  const startMs = new Date(year, monthIndex, day, start.hour, start.minute, 0, 0).getTime();
  if (end) {
    let endMs = new Date(year, monthIndex, day, end.hour, end.minute, 0, 0).getTime();
    if (endMs <= startMs) {
      endMs += MS_PER_DAY;
    }
    return { startMs, endMs };
  }
  return { startMs, endMs: startMs + DEFAULT_SLOT_DURATION_MS };
}

/**
 * Parses human-friendly slot labels such as "Fri 7:00 PM", "Friday 8:00 PM",
 * "Sat 6:30 PM", "Dec 18 7:00 PM", or "2026-12-18 19:00" into an approximate
 * 2-hour window (or explicit range) relative to `referenceNow`.
 */
export function parseSlotToApproximateWindow(
  label: string,
  referenceNow: Date = new Date()
): { startMs: number; endMs: number } | null {
  const trimmed = label.trim();
  if (!trimmed) return null;

  // 1. ISO / numeric YYYY-MM-DD (or YYYY/MM/DD) + time
  const isoMatch = trimmed.match(/(\d{4})[-/](\d{1,2})[-/](\d{1,2})(?:[T\s]+(.+))?/);
  if (isoMatch) {
    const year = Number(isoMatch[1]);
    const monthIndex = Number(isoMatch[2]) - 1;
    const day = Number(isoMatch[3]);
    const timePart = isoMatch[4] ?? '';
    const timeWin = extractTimeWindowFromText(timePart) ?? {
      start: { hour: 12, minute: 0 },
      end: null,
    };
    return buildWindowFromDateAndClock(year, monthIndex, day, timeWin.start, timeWin.end);
  }

  // 2. Month name + day (+ optional year), e.g., "Dec 18 7:00 PM", "Fri, Dec 18, 2026 7pm"
  const monthRegex =
    /\b(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?\s+(\d{1,2})(?:st|nd|rd|th)?(?:,?\s*(\d{4}))?/i;
  const monthMatch = trimmed.match(monthRegex);
  if (monthMatch) {
    const monthKey = monthMatch[1].toLowerCase();
    const monthIndex = MONTH_NAME_TO_INDEX[monthKey];
    const day = Number(monthMatch[2]);
    const explicitYear = monthMatch[3] ? Number(monthMatch[3]) : null;
    const remainder = trimmed.replace(monthMatch[0], ' ');
    const timeWin = extractTimeWindowFromText(remainder);
    if (monthIndex !== undefined && timeWin) {
      let year = explicitYear ?? referenceNow.getFullYear();
      let win = buildWindowFromDateAndClock(year, monthIndex, day, timeWin.start, timeWin.end);
      if (explicitYear === null && win.endMs < referenceNow.getTime() - MS_PER_DAY) {
        year += 1;
        win = buildWindowFromDateAndClock(year, monthIndex, day, timeWin.start, timeWin.end);
      }
      return win;
    }
  }

  // 3. Relative day ("today" / "tomorrow")
  const relMatch = trimmed.match(/\b(today|tomorrow)\b/i);
  if (relMatch) {
    const timeWin = extractTimeWindowFromText(trimmed);
    if (!timeWin) return null;
    const offsetDays = relMatch[1].toLowerCase() === 'tomorrow' ? 1 : 0;
    const target = new Date(
      referenceNow.getFullYear(),
      referenceNow.getMonth(),
      referenceNow.getDate() + offsetDays
    );
    return buildWindowFromDateAndClock(
      target.getFullYear(),
      target.getMonth(),
      target.getDate(),
      timeWin.start,
      timeWin.end
    );
  }

  // 4. Weekday + time ("Fri 7:00 PM", "Friday 8:00 PM", "Sat 6:30 PM", "Next Tue 19:00")
  const dayRegex =
    /\b(next\s+)?(sun(?:day)?|mon(?:day)?|tue(?:s(?:day)?)?|wed(?:s|nesday)?|thu(?:r(?:s(?:day)?)?)?|fri(?:day)?|sat(?:urday)?)\.?\b/i;
  const dayMatch = trimmed.match(dayRegex);
  if (dayMatch) {
    const isExplicitNext = Boolean(dayMatch[1]);
    const dayKey = dayMatch[2].toLowerCase();
    const targetDow = DAY_NAME_TO_INDEX[dayKey];
    const remainder = trimmed.replace(dayMatch[0], ' ');
    const timeWin = extractTimeWindowFromText(remainder);
    if (targetDow !== undefined && timeWin) {
      const refDow = referenceNow.getDay();
      let deltaDays = (targetDow - refDow + 7) % 7;
      if (isExplicitNext && deltaDays === 0) {
        deltaDays = 7;
      }
      const candidateDate = new Date(
        referenceNow.getFullYear(),
        referenceNow.getMonth(),
        referenceNow.getDate() + deltaDays
      );
      let win = buildWindowFromDateAndClock(
        candidateDate.getFullYear(),
        candidateDate.getMonth(),
        candidateDate.getDate(),
        timeWin.start,
        timeWin.end
      );
      if (deltaDays === 0 && win.startMs <= referenceNow.getTime()) {
        const nextWeek = new Date(
          referenceNow.getFullYear(),
          referenceNow.getMonth(),
          referenceNow.getDate() + 7
        );
        win = buildWindowFromDateAndClock(
          nextWeek.getFullYear(),
          nextWeek.getMonth(),
          nextWeek.getDate(),
          timeWin.start,
          timeWin.end
        );
      }
      return win;
    }
  }

  return null;
}

function isHourInQuietHours(hour: number, quietStartHour: number, quietEndHour: number): boolean {
  const start = ((quietStartHour % 24) + 24) % 24;
  const end = ((quietEndHour % 24) + 24) % 24;
  if (start === end) return false;
  if (start > end) {
    // Wraps past midnight, e.g., 22..9
    return hour >= start || hour < end;
  }
  return hour >= start && hour < end;
}

function normalizeBlockedDays(blockedDays?: string[]): Set<number> {
  const set = new Set<number>();
  if (!blockedDays) return set;
  for (const entry of blockedDays) {
    const idx = DAY_NAME_TO_INDEX[entry.trim().toLowerCase()];
    if (idx !== undefined) set.add(idx);
  }
  return set;
}

export function evaluateSlotsAgainstBusy(
  slots: Array<{ id: string; label: string }>,
  busy: BusyInterval[],
  opts?: EvaluateSlotsOptions
): EvaluateSlotsResult {
  const availableSlotIds: string[] = [];
  const busySlotIds: string[] = [];
  const conflictDetails: string[] = [];
  const blockedDayIndices = normalizeBlockedDays(opts?.blockedDays);
  const referenceNow = opts?.referenceNow ?? new Date();

  for (const slot of slots) {
    const win = parseSlotToApproximateWindow(slot.label, referenceNow);
    if (!win) {
      availableSlotIds.push(slot.id);
      continue;
    }

    const startDate = new Date(win.startMs);
    const reasons: string[] = [];

    if (blockedDayIndices.has(startDate.getDay())) {
      reasons.push('blocked day');
    }

    if (opts?.quietStartHour !== undefined && opts?.quietEndHour !== undefined) {
      if (isHourInQuietHours(startDate.getHours(), opts.quietStartHour, opts.quietEndHour)) {
        reasons.push('quiet hours');
      }
    }

    const overlapsBusy = busy.some(
      (interval) => interval.startMs < win.endMs && interval.endMs > win.startMs
    );
    if (overlapsBusy) {
      reasons.push('calendar busy');
    }

    if (reasons.length > 0) {
      busySlotIds.push(slot.id);
      conflictDetails.push(`${slot.label}: ${reasons.join(', ')}`);
    } else {
      availableSlotIds.push(slot.id);
    }
  }

  const notes =
    conflictDetails.length > 0
      ? `Checked free/busy (${availableSlotIds.length}/${slots.length} open). Conflicts: ${conflictDetails.join('; ')}.`
      : `Checked free/busy: all ${availableSlotIds.length} proposed slot${availableSlotIds.length === 1 ? '' : 's'} appear open.`;

  return {
    availableSlotIds,
    busySlotIds,
    notes,
  };
}
