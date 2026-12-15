import { memo, useId } from 'react'

// Local vector landscapes scale from a small game tile to the wide banner.
const skies: Record<string, string[]> = {
  abi: ['#163b45', '#81bda9', '#ffda8b', '#1b4446', '#091a24'],
  'delta-force': ['#1b465f', '#74b7d8', '#f8edc3', '#244767', '#0b1d34'],
  eft: ['#333651', '#ab9cb5', '#ffc5a2', '#534661', '#1b1b30'],
  pubg: ['#744037', '#eda763', '#fff1af', '#864330', '#2c2125'],
  cs2: ['#3c567b', '#9cc1d3', '#ffe3a8', '#92503c', '#321e23'],
  apex: ['#72283f', '#ee7771', '#ffddae', '#873049', '#300e2c'],
  custom: ['#183b51', '#41a5ac', '#94f1c3', '#155361', '#0a1d30'],
}

function Landmark({ id, light }: { id: string; light: string }) {
  switch (id) {
    case 'abi':
      return (
        <g transform="translate(354 117) rotate(-12)">
          <path d="M-10 5 -35 62H31L9 5ZM-23 15H19V22H-23ZM-15 24H14L22 51H-24Z" fillRule="evenodd" />
          <path d="M-70 -24Q-2 58 63 -38Q8 -9 -70 -24" />
          <path d="M-68 -23Q-2 -59 62 -38Q0 -9 -68 -23" fill="none" stroke="currentColor" strokeWidth="3" />
          <path
            d="M-66 -23L-25 -77 60 -38M-9 -16L-25 -77M-36 -23L-25 -77M-57 -9L-18 15M48 -18L4 14"
            stroke="currentColor"
            strokeWidth="2.3"
            fill="none"
          />
          <path d="M-31 -84H-19V-74H-31Z M-51 -4L-26 29H23L44 -9 19 24H-24Z" />
          <circle cx="-25" cy="-85" r="3" fill={light} />
          {[15, 26, 37].map((r) => (
            <path
              key={r}
              d={`M${-25 - r} -85a${r} ${r} 0 0 1 ${r} -${r}`}
              stroke={light}
              strokeWidth="1.5"
              opacity=".8"
              fill="none"
            />
          ))}
        </g>
      )
    case 'delta-force':
      return (
        <g>
          <path d="M332 181V91L318 78V62H314V56H380V62H376V78L362 91V181ZM324 56V50H370V56Z" />
          <path fill={light} d="M322 63H338V75H325ZM341 63H354V75H341ZM357 63H373L370 75H357Z" />
          <path
            d="M347 51V17M333 51V32M366 51V27M321 83H373M300 142V96M290 106H310"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
          />
          <path d="M382 177V117H447V178M272 169V132H324V171" />
        </g>
      )
    case 'eft':
      return (
        <g fill="none" stroke="currentColor" strokeWidth="3">
          <path d="M308 182L340 31 373 185M298 63H383L340 31ZM288 94H391L340 68ZM316 139L366 147 322 99 354 67 328 67 358 99 316 149 363 139" />
          <path
            strokeWidth="1.6"
            d="M0 82Q182 162 298 63Q411 110 520 41M0 106Q182 170 288 94Q418 140 520 65M383 63Q480 80 530 63M391 94Q469 108 540 82"
          />
        </g>
      )
    case 'pubg':
      return (
        <g transform="translate(334 50) rotate(13)">
          <path d="M-61 24C-57 -46 55 -46 61 24Q46 12 32 24Q16 11 0 24Q-16 11 -32 24Q-48 11 -61 24Z" />
          <path
            d="M-60 23L-10 90M-32 23L-10 90M0 23V90M32 23L10 90M60 23L10 90"
            stroke="currentColor"
            strokeWidth="1.5"
          />
          <path fill="none" stroke={light} opacity=".5" d="M-31 20Q-29 -14 0 -26Q25 -16 31 20M0 -26V20" />
          <rect x="-13" y="85" width="26" height="21" />
          <path d="M-7 86V105M7 86V105" stroke={light} strokeWidth="2" />
        </g>
      )
    case 'cs2':
      return (
        <g>
          <path
            d="M251 190V80H281V65H307V80H378V62H403V80H435V190H373V145Q373 116 343 105Q312 116 312 145V190Z"
            fillRule="evenodd"
          />
          <path d="M233 81H451V89H233ZM263 65V22H266V66ZM259 24L282 31 264 36Z" />
          {[262, 278, 294, 383, 399, 415].map((x) => (
            <rect key={x} x={x} y="104" width="5" height="15" fill={light} opacity=".65" />
          ))}
        </g>
      )
    case 'apex':
      return (
        <g>
          <path d="M227 184L274 86 290 77 303 52 321 51 339 12 357 55 379 65 416 122 446 186Z" />
          <path
            fill={light}
            d="M339 12L325 80 297 102 318 62 302 73 321 51ZM339 12L359 82 382 99 367 75 384 79 379 65 357 55Z"
          />
          <path d="M278 76L254 39 275 43Z M391 53L401 19 412 27Z" />
        </g>
      )
    default:
      return (
        <g transform="translate(350 87)">
          <circle r="61" fill="none" stroke="currentColor" strokeWidth="10" />
          <path d="M8 -50L-35 8H-4L-12 48 34 -10H4Z" />
        </g>
      )
  }
}

export const Scenery = memo(function Scenery({ id }: { id: string }) {
  const uid = useId().replaceAll(':', '')
  const [sky, haze, light, mid, ink] = skies[id] || skies.custom
  return (
    <svg viewBox="0 0 500 208" preserveAspectRatio="xMidYMid slice" className="scenery" aria-hidden="true">
      <defs>
        <linearGradient id={uid} x2="0" y2="1">
          <stop stopColor={sky} />
          <stop offset=".61" stopColor={haze} />
          <stop offset="1" stopColor={light} />
        </linearGradient>
        <radialGradient id={uid + 'sun'}>
          <stop stopColor={light} stopOpacity=".8" />
          <stop offset="1" stopColor={light} stopOpacity="0" />
        </radialGradient>
        <path id={uid + 'tree'} d="M0 -70L-8 -42H-4L-14 -26H-9L-19 -8H-3V0H3V-8H19L9 -26H14L4 -42H8Z" />
      </defs>
      <path fill={`url(#${uid})`} d="M0 0H500V208H0Z" />
      <circle cx="298" cy="92" r="124" fill={`url(#${uid}sun)`} />
      <circle cx="298" cy="92" r="44" fill={light} opacity=".92" />
      <path
        d="M167 53L249 50 219 46 251 45 287 54ZM305 74L429 62 410 58 441 56 500 52V67ZM212 109L196 103 251 102 238 99 308 106Z"
        fill={light}
        opacity=".42"
      />
      <g fill={mid}>
        <path
          opacity=".44"
          d="M0 129L55 88 78 108 136 79 149 90 172 88 223 125 257 114 295 129 345 110 388 127 450 81 469 90 500 63V208H0Z"
        />
        <path
          opacity=".65"
          d="M0 150L84 117 123 133 149 121 184 133 209 124 268 152 295 145 366 159 435 125 500 103V208H0Z"
        />
        <path opacity=".85" d="M0 152L66 133 198 176 271 160 335 171 405 140 453 135 500 121V208H0Z" />
      </g>
      <g fill={ink} color={ink}>
        <Landmark id={id} light={light} />
        <path d="M0 165L61 153 159 179 221 170 252 181 318 164 360 162 417 155 456 129 500 126V208H0Z" />
        {id !== 'cs2' &&
          [159, 186, 195, 224, 240, 259, 275, 301, 389, 400, 409, 415, 423, 439, 448, 463, 481, 494].map(
            (x, i) => (
              <use
                key={x}
                href={`#${uid}tree`}
                transform={`translate(${x} ${x > 380 ? 180 - (x - 380) * 0.4 : 189}) scale(${0.25 + ((i * 17) % 7) * 0.075 + (x > 435 ? 0.6 : 0)})`}
              />
            ),
          )}
        <path d="M203 62l10 3 6 -5 -6 8ZM230 48l8 2 5 -4 -5 6ZM395 40l6 2 6 -5 -6 7Z" />
      </g>
    </svg>
  )
})
