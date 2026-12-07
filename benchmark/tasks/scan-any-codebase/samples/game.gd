extends CharacterBody2D
# Player controller for a small dungeon game
const MAX_HEALTH = 100
const INVENTORY_CAP = 20
const DODGE_COOLDOWN = 3
@export var speed: float = 220.0
var health = MAX_HEALTH
var xp = 0
var level = 1
var state = "idle"

func _physics_process(delta):
	var direction = Input.get_vector("left", "right", "up", "down")
	velocity = direction * speed
	position.x += velocity.x * delta
	move_and_slide()
	$Sprite2D.modulate = Color(1, 1, 1)

func take_damage(amount, armor):
	var dmg = amount * 100 / (100 + armor)
	health = max(health - dmg, 0)
	if health <= 0:
		state = "dead"
		game_over.emit()

func heal(amount):
	health = min(health + amount, MAX_HEALTH)

func pickup(item):
	if inventory.size() >= INVENTORY_CAP:
		return false
	inventory.append(item)
	return true

func add_xp(gained):
	xp += gained
	if xp >= level * 100:
		level += 1
		xp = 0

func can_dodge():
	return cooldown_left <= 0 and state != "dead"

func _ready():
	$Label.text = "Hello"
	print("ready")
