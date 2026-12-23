import { useId } from 'react'
import './logo.css'

// Use the same PNG for the app and offline preview. The clip paths follow the
// clear space between the shackle, hawk and wordmark in the 1254 px artwork.
export function Logo({ full = false, animate = false }: { full?: boolean; animate?: boolean }) {
  const id = useId()
  const artwork = document.querySelector<HTMLLinkElement>('#quellhawk-artwork')!.href
  const ref = (part: string) => 'url(#' + id + part + ')'
  const size = full ? 120 : 32
  const divider = 'M0 490 H300 L432 413 Q626 274 820 413 L955 490 H1254'
  return (
    <svg
      className={'qh-logo' + (full ? ' qh-full' : '') + (animate ? ' qh-play' : '')}
      viewBox={full ? '0 0 1254 1254' : '174 53 904 904'}
      width={size} height={size} overflow="hidden"
      role={full ? 'img' : undefined} aria-label={full ? 'QuellHawk' : undefined} aria-hidden={!full}
    >
      <defs>
        <image id={id + 'art'} href={artwork} width="1254" height="1254" />
        <clipPath id={id + 'lock'}><path d={divider + ' V0 H0 Z'} /></clipPath>
        <clipPath id={id + 'face'}><path d={divider + ' V960 H0 Z'} /></clipPath>
        <clipPath id={id + 'iris'}><circle cx="625" cy="645" r="265" /></clipPath>
        {full && <clipPath id={id + 'type'}><rect y="960" width="1254" height="294" /></clipPath>}
      </defs>
      <circle className="qh-pulse" cx="625" cy="643" r="290" fill="none" stroke="#28cafa" strokeWidth="6" />
      <g className="qh-mark">
        <g className="qh-shackle">
          <use href={'#' + id + 'art'} clipPath={ref('lock')} />
        </g>
        <g className="qh-body">
          <use href={'#' + id + 'art'} clipPath={ref('face')} />
          <g clipPath={ref('iris')} fill="#001b38">
            <path className="qh-lid qh-upper" d="M350 350H900V647Q624 556 350 647Z" />
            <path className="qh-lid qh-lower" d="M350 645Q624 554 900 645V920H350Z" />
            <path className="qh-scan" d="M375 637Q625 561 875 637" fill="none" stroke="#0fe8f7" strokeWidth="9" />
          </g>
          <path className="qh-glint" fill="white" d="M662 510 Q666 590 747 594 Q666 598 662 678 Q658 598 577 594 Q658 590 662 510Z" />
        </g>
      </g>
      {full && (
        <g className="qh-type">
          <use clipPath={ref('type')} href={'#' + id + 'art'} />
        </g>
      )}
    </svg>
  )
}
