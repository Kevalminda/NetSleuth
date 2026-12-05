import { Canvas, useFrame, useThree } from '@react-three/fiber'
import { Line, OrbitControls } from '@react-three/drei'
import { useEffect, useMemo, useRef } from 'react'
import { CanvasTexture } from 'three'
import type { Mesh } from 'three'
import type { NetworkNode } from '../../types'
import { nodes } from '../../data/demo'
function ContextGuard({ onLost }: { onLost: () => void }) { const gl = useThree(s => s.gl); useEffect(() => { const canvas = gl.domElement; canvas.addEventListener('webglcontextlost', onLost); return () => canvas.removeEventListener('webglcontextlost', onLost) }, [gl, onLost]); return null }
// Keep labels inside the WebGL scene: no nested React DOM roots or remote fonts.
function NodeLabel({ text, selected }: { text: string; selected: boolean }) {
  const texture = useMemo(() => {
    const canvas = document.createElement('canvas')
    canvas.width = 256
    canvas.height = 48
    const context = canvas.getContext('2d')!
    context.font = '24px Segoe UI, sans-serif'
    context.textAlign = 'center'
    context.textBaseline = 'middle'
    context.fillStyle = selected ? '#b4eee7' : '#a8bfcb'
    context.fillText(text, 128, 24)
    return new CanvasTexture(canvas)
  }, [text, selected])
  useEffect(() => () => texture.dispose(), [texture])
  return <sprite position={[0, -.48, 0]} scale={[1.7, .32, 1]}>
    <spriteMaterial map={texture} transparent depthTest={false} />
  </sprite>
}
function Node({ node, selected, onSelect, motion }: { node: NetworkNode; selected: boolean; onSelect: (node: NetworkNode) => void; motion: boolean }) {
  const ref = useRef<Mesh>(null)
  useFrame(({ clock }) => { if (ref.current && motion) ref.current.rotation.y = Math.sin(clock.elapsedTime * .5) * .12 })
  const local = node.role !== 'Remote endpoint'
  return <group position={node.position}>
<mesh ref={ref} onClick={e => { e.stopPropagation(); onSelect(node) }}>
<icosahedronGeometry args={[node.id === 'gateway' ? .4 : .22, 1]} />
<meshStandardMaterial color={selected ? '#b4eee7' : local ? '#43c6ba' : '#628db9'} roughness={.5} metalness={.15} />
</mesh>
<NodeLabel text={node.label} selected={selected} />
</group>
}
export default function TopologyScene({ motion, selected, onSelect, onContextLost }: { motion: boolean; selected: string; onSelect: (node: NetworkNode) => void; onContextLost: () => void }) {
  return <Canvas frameloop={motion ? 'always' : 'demand'} dpr={[1, 1.5]} camera={{ position: [0, 2.8, 8.5], fov: 45 }} gl={{ antialias: true, powerPreference: 'low-power' }}>
<ContextGuard onLost={onContextLost} />
<ambientLight intensity={1.6} />
<directionalLight position={[3, 5, 4]} intensity={2} />{nodes.slice(1).map(n => <Line key={n.id} points={[[0, 0, 0], n.position]} color={selected === n.id ? '#74d9d0' : '#3e626e'} lineWidth={1} />)}{nodes.map(node => <Node key={node.id} node={node} selected={node.id === selected} onSelect={onSelect} motion={motion} />)}<OrbitControls enablePan={false} minDistance={5} maxDistance={13} maxPolarAngle={Math.PI * .8} />
</Canvas>
}
