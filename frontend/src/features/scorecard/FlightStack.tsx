// Ilustración decorativa. La información de la auditoría permanece en el HTML.
export function FlightStack({ busy }: { busy: boolean }) {
  return (
    <svg
      className={"flight-stack" + (busy ? " scanning" : "")}
      aria-hidden="true"
      viewBox="0 0 520 252"
      fill="none"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <defs>
        <pattern
          id="pf-grid"
          width="64"
          height="32"
          patternUnits="userSpaceOnUse"
        >
          <path
            d="M0 0 64 32M0 32 64 0"
            stroke="#b5c3d3"
            strokeOpacity=".19"
            strokeWidth=".75"
          />
        </pattern>
        <radialGradient id="pf-falloff">
          <stop offset=".3" stopColor="white" />
          <stop offset="1" stopColor="white" stopOpacity="0" />
        </radialGradient>
        <mask id="pf-field">
          <ellipse
            cx="260"
            cy="137"
            rx="258"
            ry="122"
            fill="url(#pf-falloff)"
          />
        </mask>
        <linearGradient id="pf-metal" x2="0.85" y2="0.5">
          <stop stopColor="#59606b" />
          <stop offset=".45" stopColor="#33373c" />
          <stop offset="1" stopColor="#1d2126" />
        </linearGradient>
        <linearGradient id="pf-wall">
          <stop stopColor="#44484d" />
          <stop offset=".48" stopColor="#24272a" />
          <stop offset=".5" stopColor="#414449" />
          <stop offset=".53" stopColor="#191b1e" />
          <stop offset="1" stopColor="#0d0f11" />
        </linearGradient>
        <linearGradient id="pf-copper">
          <stop stopColor="#ffb580" />
          <stop offset=".5" stopColor="#ff7836" />
          <stop offset="1" stopColor="#f04915" />
        </linearGradient>
        <radialGradient id="pf-light">
          <stop stopColor="#ff6324" stopOpacity=".82" />
          <stop offset=".7" stopColor="#ff6324" stopOpacity=".27" />
          <stop offset="1" stopColor="#ff6324" stopOpacity="0" />
        </radialGradient>
        <path
          id="pf-face"
          d="M-100 -5 -11 -50Q0 -55 11 -50L100 -5Q110 0 100 5L11 50Q0 55 -11 50L-100 5Q-110 0 -100 -5Z"
        />
        <g id="pf-layer">
          <path
            d="M-105 0V11Q-105 14 -100 16L-11 61Q0 66 11 61L100 16Q105 14 105 11V0"
            fill="url(#pf-wall)"
            stroke="#676b70"
            strokeWidth=".8"
          />
          <use
            href="#pf-face"
            fill="url(#pf-metal)"
            stroke="#9da3aa"
            strokeWidth=".85"
          />
          <use
            href="#pf-face"
            transform="scale(.89)"
            stroke="#959da5"
            strokeOpacity=".45"
          />
          <path d="m-88 16 19 9.5m6 3 4 2" stroke="#090b0d" strokeWidth="3.3" />
          <path d="m-88 16 19 9.5m6 3 4 2" stroke="#ff9665" strokeWidth="1.8" />
          <path
            d="m58 31 32 -16"
            stroke="#a19a91"
            strokeWidth="3.4"
            strokeDasharray="1 4"
          />
        </g>
        <g id="pf-traces">
          <path
            d="M172 131 107 98V80L78 66M173 143 121 117H85L57 103M175 155 124 181H96L57 201M202 172 161 193V209L126 227"
            stroke="#626973"
            strokeWidth="1"
          />
          <g fill="#16191c" stroke="#a0a7b1">
            <ellipse cx="78" cy="66" rx="4" ry="2.5" />
            <ellipse cx="57" cy="103" rx="4" ry="2.5" />
            <ellipse cx="57" cy="201" rx="4" ry="2.5" />
            <ellipse cx="126" cy="227" rx="4" ry="2.5" />
          </g>
          <path
            className="route"
            pathLength="1"
            d="M93 157H114L154 137H184"
            stroke="#ff854b"
            strokeWidth="1.7"
          />
          <ellipse cx="93" cy="157" rx="4" ry="2.5" fill="#ff854b" />
          <path stroke="#878b90" d="M126 50h8m-4 -4v8M29 145h8m-4 -4v8" />
        </g>
      </defs>
      <path d="M0 0H520V252H0Z" fill="url(#pf-grid)" mask="url(#pf-field)" />
      <use href="#pf-traces" />
      <use href="#pf-traces" transform="translate(520 0) scale(-1 1)" />
      <g transform="translate(260 166)">
        <use href="#pf-face" y="22" fill="#060708" opacity=".65" />
        <use href="#pf-layer" />
        <use href="#pf-face" fill="url(#pf-light)" />
      </g>
      <g transform="translate(260 122)">
        <g className="stack-core">
          <use href="#pf-layer" />
          <use
            href="#pf-face"
            fill="url(#pf-light)"
            stroke="url(#pf-copper)"
            strokeWidth="2"
          />
          <path
            d="M-99 10 -11 54Q0 60 11 54L99 10"
            stroke="#ff7131"
            strokeWidth="2"
          />
          <path
            d="M-80 30V51M80 30V51"
            stroke="#fc7f42"
            strokeDasharray="2 4"
          />
        </g>
      </g>
      <g transform="translate(260 76)">
        <g className="stack-top">
          <use href="#pf-layer" />
          <use
            href="#pf-face"
            transform="scale(.89)"
            fill="#17191b"
            stroke="#76797e"
          />
          <g className="stack-plane">
            <path d="M-55 -4 52 -27 5 30 -8 7Z" fill="url(#pf-copper)" />
            <path d="M-8 7 52 -27 -2 14 -14 19Z" fill="#a2360c" />
            <path d="M-55 -4 52 -27 -8 7Z" fill="#ffac77" />
            <path d="m-8 7 60 -34" stroke="#ffe3cb" strokeWidth="1.3" />
          </g>
          <path
            d="M-80 29V50M80 29V50"
            stroke="#b7b9ba"
            strokeDasharray="2 4"
          />
        </g>
      </g>
    </svg>
  );
}
