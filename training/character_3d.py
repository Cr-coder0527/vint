"""Vint's character in 3D: a plush cat with the ears of the logo and, for a face, a dark screen where three dots tell
how sure it is. Modelled and rendered here, from nothing but this file, with Blender (Cycles):

    blender -b -P training/character_3d.py -- OUT_DIR [what] [size] [samples] [--night]

`what`: "all" (one picture, to look at), layers by name (tail, body, ear-l, ear-r, head, paws), or "layers" for all. `--night`: lit for the dark page, dimmer, edged with the page's blue, its own screen shining on the fur. The layers are cut so that
the page moves them (vint/data/character.js): each one is lit with the others there, which cast their shadows on it but
are not drawn. The dots are not in the pictures: the page draws them, they are what changes."""
import math
import os
import sys

import bpy
from mathutils import Vector

ARGS = sys.argv[sys.argv.index("--") + 1:] if "--" in sys.argv else ["."]
NIGHT = "--night" in ARGS
ARGS = [a for a in ARGS if a != "--night"]
OUT = ARGS[0]
WHAT = ARGS[1] if len(ARGS) > 1 else "all"
SIZE = int(ARGS[2]) if len(ARGS) > 2 else 700
SAMPLES = int(ARGS[3]) if len(ARGS) > 3 else 96

LAYERS = ["tail", "body", "ear-l", "ear-r", "head", "paws"]
WHITE, INNER, BLUE = (0.945, 0.95, 0.965), (0.36, 0.50, 0.95), (0.055, 0.17, 1.0)
HEAD, FACE = Vector((0, 0, 1.60)), (0.62, 0.43)


def clean():
    bpy.ops.wm.read_factory_settings(use_empty=True)
    s = bpy.context.scene
    s.render.engine = "CYCLES"
    prefs = bpy.context.preferences.addons["cycles"].preferences
    try:
        prefs.compute_device_type = "METAL"
        prefs.get_devices()
        for d in prefs.devices:
            d.use = d.type != "CPU"
        s.cycles.device = "GPU"
    except TypeError:
        s.cycles.device = "CPU"
    s.cycles.samples, s.cycles.use_denoising = SAMPLES, True
    s.cycles.max_bounces, s.cycles.transparent_max_bounces = 8, 12
    s.render.film_transparent = True
    s.render.image_settings.file_format, s.render.image_settings.color_mode = "PNG", "RGBA"
    s.view_settings.view_transform = "Standard"  # a white that stays white, and the blue of the page
    s.view_settings.exposure = -0.24
    return s


def fur_material(name, colour, roughness=0.55):
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    n = m.node_tree.nodes
    n.clear()
    out = n.new("ShaderNodeOutputMaterial")
    hair = n.new("ShaderNodeBsdfHairPrincipled")
    hair.parametrization = "COLOR"
    hair.model = "CHIANG"
    for k, v in (("Color", (*colour, 1)), ("Roughness", roughness), ("Radial Roughness", 0.75), ("Random Color", 0.06)):
        if k in hair.inputs:
            hair.inputs[k].default_value = v
    m.node_tree.links.new(hair.outputs[0], out.inputs[0])
    return m


def skin_material(name, colour, roughness=0.9, **more):
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    b = m.node_tree.nodes["Principled BSDF"]
    b.inputs["Base Color"].default_value = (*colour, 1)
    b.inputs["Roughness"].default_value = roughness
    for k, v in more.items():
        b.inputs[k].default_value = v
    return m


def blob(name, place, shape, detail=5):
    """A sphere whose points go where `shape` (unit vector -> point) puts them."""
    bpy.ops.mesh.primitive_ico_sphere_add(subdivisions=detail, radius=1)
    o = bpy.context.object
    o.name = name
    for v in o.data.vertices:
        v.co = shape(v.co.normalized())
    o.location = place
    bpy.ops.object.shade_smooth()
    return o


def power(x, p):
    return math.copysign(abs(x) ** p, x)


def head_shape(u):
    """The logo's skull, made soft: wide and a little flat between the ears, narrower at the chin."""
    x, y, z = power(u.x, 0.86), power(u.y, 0.92), power(u.z, 0.86)
    narrow = 1 - 0.17 * max(0, -z) ** 1.4 - 0.05 * max(0, z)
    return Vector((x * 0.86 * narrow, y * 0.70 * (1 - 0.10 * max(0, -z)), z * (0.72 if z > 0 else 0.76)))


def body_shape(u):
    wide = 1 + 0.26 * max(0, -u.z) - 0.10 * max(0, u.z)
    return Vector((u.x * 0.56 * wide, u.y * 0.50 * wide, power(u.z, 0.9) * 0.62))


def ear_shape(side):
    def shape(u):
        t = (u.z + 1) / 2  # 0 at the root, 1 at the tip
        r = (1 - t) ** 0.80 * 0.40 + 0.012
        x, y = power(u.x, 0.9) * r, u.y * r * 0.52
        return Vector((x + side * 0.07 * t, y + 0.05 * t, t * 0.86))
    return shape


def face_screen():
    """A dark, slightly domed glass set in the fur, where the dots appear."""
    import bmesh
    me = bpy.data.meshes.new("screen")
    o = bpy.data.objects.new("screen", me)
    bpy.context.collection.objects.link(o)
    bm = bmesh.new()
    rings, seg, grid = 26, 96, []
    for i in range(rings + 1):
        r, row = i / rings, []
        for j in range(seg):
            a = 2 * math.pi * j / seg
            x, z = power(math.cos(a), 0.66) * FACE[0] * r, power(math.sin(a), 0.66) * FACE[1] * r
            u = Vector((x / 0.86, -1, (z - 0.03) / 0.74))
            # on the front of the head, a little forward, and domed: the edge goes into the fur
            y = -0.70 * math.sqrt(max(0, 1 - abs(u.x) ** 2.35 - abs(u.z) ** 2.35)) ** 0.9 - 0.055 * (1 - r ** 6) + 0.05 * r ** 10
            row.append(bm.verts.new((x, y, z - 0.03)))
        grid.append(row)
    for i in range(rings):
        for j in range(seg):
            k = (j + 1) % seg
            if i == 0:
                bm.faces.new((grid[0][0], grid[1][j], grid[1][k])) if j == 0 else bm.faces.new((grid[0][j], grid[1][j], grid[1][k]))
            else:
                bm.faces.new((grid[i][j], grid[i + 1][j], grid[i + 1][k], grid[i][k]))
    bmesh.ops.recalc_face_normals(bm, faces=bm.faces)
    bm.to_mesh(me)
    for p in me.polygons:
        p.use_smooth = True
    o.location = HEAD
    o.data.materials.append(skin_material("glass", (0.0022, 0.0035, 0.011), 0.55, **{"Specular IOR Level": 0.12, "Coat Weight": 0.16, "Coat Roughness": 0.10}))
    return o


def dots(state="good"):
    """The three dots of the logo, lit from inside: for the pictures that stand alone (the page draws its own)."""
    m = bpy.data.materials.new("glow")
    m.use_nodes = True
    b = m.node_tree.nodes["Principled BSDF"]
    b.inputs["Base Color"].default_value = (0, 0, 0, 1)
    b.inputs["Emission Color"].default_value, b.inputs["Emission Strength"].default_value = (0.084, 0.205, 1.0, 1), 1.55
    out = []
    for i, x in enumerate((-0.27, 0, 0.27)):
        y = -0.70 - 0.062 + abs(x) ** 2 * 0.36
        if state == "sure":
            c = bpy.data.curves.new("arc", "CURVE")
            c.dimensions, c.bevel_depth, c.bevel_resolution = "3D", 0.026, 6
            sp = c.splines.new("BEZIER")
            sp.bezier_points.add(2)
            for bp, (dx, dz) in zip(sp.bezier_points, ((-0.085, -0.035), (0, 0.05), (0.085, -0.035))):
                bp.co, bp.handle_left_type, bp.handle_right_type = (x + dx, y - 0.01, dz), "AUTO", "AUTO"
            c.use_fill_caps = True
            o = bpy.data.objects.new("arc", c)
            bpy.context.collection.objects.link(o)
        else:
            o = blob(f"dot{i}", (x, y, 0), lambda u: Vector((u.x * 0.088, u.y * 0.022, u.z * 0.088)), 4)
        o.location = Vector(o.location) + HEAD + Vector((0, 0, -0.03))
        if state != "sure":
            o.rotation_euler = (0, 0, x * 0.85)
        o.data.materials.append(m)
        out.append(o)
    return out


def in_face(v, grow=0.0):
    return v.y < -0.05 and abs(v.x / (FACE[0] - 0.055 + grow)) ** 3 + abs((v.z + 0.03) / (FACE[1] - 0.055 + grow)) ** 3 < 1


def tail():
    c = bpy.data.curves.new("tail", "CURVE")
    c.dimensions, c.bevel_depth, c.bevel_resolution, c.resolution_u, c.use_fill_caps = "3D", 0.105, 8, 24, True
    s = c.splines.new("BEZIER")
    pts = [((0.34, 0.30, 0.20), 1.0), ((0.92, 0.30, 0.22), 1.0), ((1.12, 0.26, 0.72), 1.0), ((0.98, 0.22, 1.08), 0.92)]
    s.bezier_points.add(len(pts) - 1)
    for b, (p, r) in zip(s.bezier_points, pts):
        b.co, b.radius, b.handle_left_type, b.handle_right_type = p, r, "AUTO", "AUTO"
    o = bpy.data.objects.new("tail", c)
    bpy.context.collection.objects.link(o)
    bpy.ops.object.select_all(action="DESELECT")  # convert() takes everything selected, and would drop the fur of the rest
    bpy.context.view_layer.objects.active = o
    o.select_set(True)
    bpy.ops.object.convert(target="MESH")
    o = bpy.context.object
    bpy.ops.object.shade_smooth()
    tip = blob("tip", (0.97, 0.21, 1.12), lambda u: u * 0.155, 4)
    return o, tip


def fur(o, colour, length, count, seed=1, bald=None, children=70, thick=1.0, droop=0.0):
    """Fine short hair: `bald` (point -> True) leaves a place without any."""
    o.data.materials.clear()
    o.data.materials.append(skin_material(o.name + "-skin", tuple(x * 0.92 for x in colour)))
    o.data.materials.append(fur_material(o.name + "-fur", colour))
    g = o.vertex_groups.new(name="fur")
    for v in o.data.vertices:
        g.add([v.index], 0.0 if bald and bald(v.co) else 1.0, "REPLACE")
    m = o.modifiers.new("fur", "PARTICLE_SYSTEM")
    ps, p = o.particle_systems[-1], o.particle_systems[-1].settings
    ps.seed, ps.vertex_group_density = seed, "fur"
    p.type, p.count, p.hair_length, p.hair_step = "HAIR", count, length, 4
    p.use_advanced_hair = True
    p.normal_factor, p.factor_random, p.tangent_factor = 0.020, 0.0035, 0.0
    p.child_type, p.rendered_child_count, p.child_length = "INTERPOLATED", children, 1.0
    p.child_length_threshold = 0.0
    p.roughness_1, p.roughness_1_size, p.roughness_endpoint, p.roughness_2 = 0.007, 0.25, 0.020, 0.008
    p.clump_factor, p.clump_shape = 0.05, 0.0
    p.root_radius, p.tip_radius, p.radius_scale, p.shape = 1.0, 0.25, 0.0036 * thick, 0.1
    p.render_step, p.display_step = 4, 2
    p.material = 2
    p.effector_weights.gravity = droop
    return m


def light(name, place, energy, size, colour=(1, 1, 1), at=(0, 0, 1.1)):
    d = bpy.data.lights.new(name, "AREA")
    d.energy, d.size, d.color = energy, size, colour
    o = bpy.data.objects.new(name, d)
    bpy.context.collection.objects.link(o)
    o.location = place
    o.rotation_euler = (Vector(at) - Vector(place)).to_track_quat("-Z", "Y").to_euler()
    return o


def build():
    s = clean()
    head = blob("head", HEAD, head_shape, 6)
    fur(head, WHITE, 0.070, 14000, 1, bald=in_face, children=70)
    screen = face_screen()
    ears = []
    for side in (-1, 1):
        e = blob(f"ear{side}", HEAD + Vector((side * 0.50, 0.06, 0.40)), ear_shape(side), 5)
        e.rotation_euler = (0, side * 0.26, 0)
        inner = lambda v, side=side: v.y < 0.03 and 0.08 < v.z < 0.60 and abs(v.x - side * 0.04) < (0.68 - v.z) * 0.44  # noqa: E731
        fur(e, WHITE, 0.050, 3400, 13 + side, bald=inner, children=80)
        i = blob(f"inner{side}", e.location, lambda u, side=side: Vector((ear_shape(side)(u).x * 0.74, ear_shape(side)(u).y * 0.9 - 0.055, ear_shape(side)(u).z * 0.76 + 0.04)), 5)
        i.rotation_euler = e.rotation_euler
        fur(i, INNER, 0.028, 1800, 23 + side, children=60)
        ears.append([e, i])
    body = blob("body", (0, 0.06, 0.60), body_shape, 6)
    fur(body, WHITE, 0.070, 11000, 5, children=70)
    # the front paws hang a little lower than it sits: in the page, over the edge of what it sits on
    f = blob("foot", (-0.27, -0.46, 0.13), lambda u: Vector((u.x * (0.195 - 0.022 * u.z), u.y * 0.25, power(u.z, 0.82) * 0.235)), 5)
    fur(f, WHITE, 0.052, 3600, 33, children=70)
    paws = [f, f.copy()]
    paws[1].location.x = 0.27
    paws[1].name = "foot-r"
    bpy.context.collection.objects.link(paws[1])
    t, tip = tail()
    fur(t, WHITE, 0.058, 5200, 11, children=70)
    fur(tip, BLUE, 0.062, 2400, 12, children=70)

    w = bpy.data.worlds.new("w")
    s.world = w
    w.use_nodes = True
    sky = w.node_tree.nodes["Background"].inputs
    if NIGHT:
        sky[0].default_value, sky[1].default_value = (0.42, 0.52, 1.0, 1), 0.17
        light("key", (-1.8, -3.6, 4.6), 185, 3.4, (0.90, 0.94, 1.0))
        light("fill", (3.6, -2.4, 1.2), 26, 3.6, (0.45, 0.58, 1.0))
        light("rim-r", (3.0, 2.6, 2.6), 520, 1.8, (0.16, 0.32, 1.0))
        light("rim-l", (-3.0, 2.6, 2.2), 420, 1.8, (0.16, 0.32, 1.0))
        d = bpy.data.lights.new("screen-light", "POINT")
        d.energy, d.color, d.shadow_soft_size = 7, (0.12, 0.27, 1.0), 0.22
        o = bpy.data.objects.new("screen-light", d)
        o.location = HEAD + Vector((0, -1.12, -0.12))
        o.visible_camera = o.visible_glossy = False
        bpy.context.collection.objects.link(o)
    else:
        sky[0].default_value, sky[1].default_value = (0.86, 0.90, 1.0, 1), 0.85
        light("key", (-2.6, -3.4, 4.2), 420, 3.2, (1.0, 0.965, 0.92))
        light("fill", (3.4, -2.6, 1.8), 130, 3.6, (0.86, 0.91, 1.0))
        light("rim", (1.4, 3.2, 3.6), 300, 1.8, (0.80, 0.88, 1.0))

    cam = bpy.data.cameras.new("cam")
    c = bpy.data.objects.new("cam", cam)
    bpy.context.collection.objects.link(c)
    cam.lens = 95
    c.location = (0, -9.4, 1.75)
    c.rotation_euler = (Vector((0.12, 0, 1.33)) - c.location).to_track_quat("-Z", "Y").to_euler()
    s.camera = c
    s.render.resolution_x, s.render.resolution_y = SIZE, round(SIZE * 1.12)
    return s, {"head": [head, screen], "ear-l": ears[0], "ear-r": ears[1], "body": [body], "paws": paws, "tail": [t, tip]}


def render(s, parts, what, alone=False):
    """`alone`: without the other parts, so without their shadows: what is inside another part is black otherwise, and
    shows when the page moves them (training/character_pack.py mixes the two)."""
    for name, objects in parts.items():
        for o in objects:
            o.visible_camera = what == "all" or name == what
            o.hide_render = alone and name != what
    s.render.filepath = os.path.join(OUT, f"{what}{'-alone' if alone else ''}.png")
    bpy.ops.render.render(write_still=True)


if __name__ == "__main__":
    scene, parts = build()
    if WHAT in ("layers", "map"):  # where the page draws the dots: the first and the last, as shares of the picture
        import json
        from bpy_extras.object_utils import world_to_camera_view
        bpy.context.view_layer.update()
        at = [world_to_camera_view(scene, scene.camera, HEAD + Vector((x, -0.74, -0.03))) for x in (-0.27, 0.27)]
        with open(os.path.join(OUT, "map.json"), "w") as f:
            json.dump([[round(v.x, 5), round(1 - v.y, 5)] for v in at], f)
    if WHAT == "map":
        sys.exit()
    if WHAT == "all":
        parts["dots"] = dots(ARGS[4] if len(ARGS) > 4 else "good")
    for w in (LAYERS if WHAT == "layers" else WHAT.split(",")):
        render(scene, parts, w)
        if w in LAYERS and w != "paws":  # these are in front of everything
            render(scene, parts, w, alone=True)
