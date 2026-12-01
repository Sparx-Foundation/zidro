using System;
using System.Threading;

namespace Demo.Game {
    public class Entity {
        public float x, y;
        public string tag = "entity";
    }
    public class Player : Entity {
        public static Player Local;
        public static int Count;
        public int health = 100;
        public double speed = 4.5;
        public bool alive = true;
        public string name;
        public Weapon weapon;
        public long score;
        public Player(string n) { name = n; weapon = new Weapon(); Count++; }
        public void Damage(int amount) { health -= amount; if (health < 0) health = 100; }
    }
    public class Weapon {
        public int ammo = 30;
        public float damage = 12.5f;
    }
    public static class Program {
        static Player[] players;
        public static void Main() {
            players = new Player[] { new Player("Alice"), new Player("Bob"), new Player("Carol") };
            Player.Local = players[0];
            Console.WriteLine("ready");
            while (true) {
                foreach (var p in players) { p.Damage(1); p.score += 10; }
                Thread.Sleep(200);
            }
        }
    }
}
